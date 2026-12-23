<!-- PDF page 1 -->

# FAEST v3: Algorithm Specifications

**Version 3.0**

Carsten Baum<sup>1</sup>, Ward Beullens<sup>2</sup>, Lennart Braun<sup>3</sup>, Cyprien Delpech de Saint Guilhem<sup>4</sup>, Michael Klooß<sup>5</sup>, Christian Majenz<sup>1</sup>, Shibam Mukherjee<sup>6,7</sup>, Emmanuela Orsini<sup>8</sup>, Sebastian Ramacher<sup>9</sup>, Christian Rechberger<sup>6</sup>, Lawrence Roy<sup>2</sup>, and Peter Scholl<sup>10</sup>

<sup>1</sup> Technical University of Denmark \
<sup>2</sup> IBM Research Europe \
<sup>3</sup> Université Paris Cité, CNRS, IRIF \
<sup>4</sup> 3MI Labs \
<sup>5</sup> Karlsruhe Institute of Technology \
<sup>6</sup> Graz University of Technology \
<sup>7</sup> Know Center \
<sup>8</sup> Bocconi University \
<sup>9</sup> AIT Austrian Institute of Technology \
<sup>10</sup> Aarhus University

September 1, 2026

<!-- PDF page 2 -->

## Table of Contents

1 Introduction 4 \
&emsp;1.1 Changelog 5 \
2 Overview of Algorithms 6 \
&emsp;2.1 VOLE and VOLE-in-the-Head 6 \
&emsp;2.2 ZK Proof Phase Using QuickSilver 10 \
&emsp;2.3 Putting Things Together 12 \
3 Main Parameters and Building Blocks 13 \
&emsp;3.1 FAEST and FAEST-EM Parameter Sets 13 \
&emsp;3.2 Data Types and Conversions 15 \
&emsp;3.3 Cryptographic Primitives 17 \
4 Additional Building Blocks 19 \
&emsp;4.1 AES and Rijndael 19 \
&emsp;4.2 Universal Hashing 22 \
5 VOLE-in-the-Head Functions 26 \
&emsp;5.1 Building Blocks for BAVC and FAEST Commitments 26 \
&emsp;5.2 Batch All-but-One Vector Commitments 27 \
&emsp;5.3 BAVC Correctness 28 \
&emsp;5.4 Seed Expansion and Conversion to VOLE 31 \
&emsp;5.5 Challenge Decomposition. 33 \
6 Creating VOLE Commitments and Masks with CRT 35 \
&emsp;6.1 Overview. 35 \
&emsp;6.2 Precomputed CRT Tables 37 \
&emsp;6.3 VOLECommit and VOLEReconstruct Algorithms 38 \
7 Zero-Knowledge Constraints for AES and Rijndael 44 \
&emsp;7.1 VOLE-ZK Operations 44 \
&emsp;7.2 An Overview of the OWF evaluation using VOLE Commitments 44 \
&emsp;7.3 Building Blocks for VOLE-ZK 48 \
&emsp;7.4 AES-related field arithmetic in VOLE-ZK 48 \
&emsp;7.5 Building Blocks for AES and Rijndael in VOLE-ZK 49 \
&emsp;7.6 Witness Extension 55 \
&emsp;7.7 Deriving Constraints for the Key Expansion Routine 55 \
&emsp;7.8 Deriving Constraints for the Encryption Routine 57 \
&emsp;7.9 Complete OWF Constraints 61 \
8 The FAEST Signature Scheme 64 \
&emsp;8.1 Key Generation 64 \
&emsp;8.2 Signing 64 \
&emsp;8.3 Verification 66 \
9 Performance Analysis 68 \
10 Security Evaluation 71 \
&emsp;10.1 Security Against Known Attacks 71 \
&emsp;10.2 Concrete Analysis of AES as a OWF 73 \
&emsp;10.3 Preliminaries for Security Reductions 77 \
&emsp;10.4 Bounding the Preimages of \(\mathsf{H}_4\) 82 \
&emsp;10.5 Properties of VOLECommit 84 \
&emsp;10.6 Properties of KOS Consistency Check 97 \
&emsp;10.7 Overview of the security proof 99 \
&emsp;10.8 Switching to False Statements 101

<!-- PDF page 3 -->

&emsp;10.9 EUF-KO 103 \
&emsp;10.10 EUF-CMA 115 \
&emsp;10.11 QROM proof (NEW) 122 \
11 Advantages and Limitations 140 \
&emsp;11.1 Advantages 140 \
&emsp;11.2 Limitations 140 \
A Details on Finite Fields 144 \
&emsp;A.1 Finite Field Generator Elements 144 \
&emsp;A.2 Affine Layer of S-box as a Function of the Conjugates 145 \
B Deriving the CRT Multiplication Tables 145 \
&emsp;B.1 Conventions 145 \
&emsp;B.2 Places, residues, and the degree budget 146 \
&emsp;B.3 Cost of a place, and the choice of places 146 \
&emsp;B.4 The linear maps 147 \
&emsp;B.5 Assembling \(\mathbf{F}\), \(\mathbf{G}\), \(\mathbf{W}_{\mathrm{tree}}\) and \(\mathbf{W}_{\mathrm{gate}}\) 148 \
&emsp;B.6 Verification 148 \
&emsp;B.7 Implementing the product without the tables 148 \
&emsp;B.8 Parameter set data 149

<!-- PDF page 4 -->

## 1 Introduction

This document describes and specifies version 3 of the FAEST digital signature algorithm. It presents the underlying cryptographic components and specifies the building blocks used to construct the FAEST algorithm.

The design of FAEST is intended to provide security against attacks by quantum computers by relying only on information-theoretic and symmetric-key cryptographic primitives. In particular, in addition to the standard SHA3 hash function, the security of FAEST is tightly linked to the security of AES128, AES192 and AES256, based on which the NIST security categories 1, 3, and 5 are defined.

*Overview.* A key pair \((\mathsf{pk}, \mathsf{sk})\) for the FAEST signature algorithm is defined as \(\mathsf{pk} = (x, y)\) and \(\mathsf{sk} = k\) such that \(E_k(x) = y\), where \(E\) is a block cipher-based encryption function, \(k\) is a secret key and \(x\) is a plaintext for \(E\). The signature is derived from a non-interactive argument of knowledge of \(\mathsf{sk}\), similarly to other post-quantum signature algorithms such as Picnic [CDG<sup>+</sup>17, ZCD<sup>+</sup>20] or Banquet [BDK<sup>+</sup>21]. However, the argument system used in FAEST is not constructed in the MPC-in-the-Head (MPCitH) framework [IKOS07], but using a new tool called VOLE-in-the-Head (VOLEitH)<sup>11</sup> [BBD<sup>+</sup>23] which enables the use of efficient VOLE-based proof systems.

There is some similarity between the VOLEitH technique and MPCitH constructions such as Picnic, for instance, both can be seen as initially creating an \(N\)-out-of-\(N\) secret sharing of the witness for the zero-knowledge proof. However, the zero-knowledge proof phase of a VOLEitH construction like FAEST is very different, and not based on MPC (multi-party computation). Instead, VOLEitH is closer to secure two-party computation, since VOLE is a two-party primitive, and also relies on techniques from other two-party protocols such as oblivious transfer extension [IKNP03, Roy22].

To construct the FAEST signature algorithm, the interactive argument system resulting from combining VOLEitH with a variant of the QuickSilver information-theoretic proof system [YSWW21] is made non-interactive by the Fiat–Shamir transform [FS87]. Two security proofs are presented, one in the random oracle model (ROM) and one in the quantum-accessible ROM (QROM). The ROM proof has a modular structure and models FAEST as closely as possible. The QROM proof is less modular by necessity, and gives up on faithfully modeling one detail of FAEST. The QROM proof yields a bound that gives meaningful concrete security guarantees against quantum adversaries. Up to the expected speed-ups due to quantum search, collision-finding and any additional known algorithm, it is similar to the ROM bound. This is achieved by employing a lossy-key argument and round-by-round soundness, avoiding the security loss associated with most extraction techniques for the Fiat Shamir transformation. The ROM proof, using the coarse-grained attack complexity measure of query complexity, provides a bound on the number of queries necessary to break FAEST that is close to the bit security target. Accepting the premise of the ROM, this implies that FAEST provably reaches its main goal of existential unforgeability against chosen message attacks.

*Design choices.* In addition to the VOLEitH construction, the main design choices made for the FAEST algorithm were:

- Using QuickSilver as the information-theoretic proof system.
- Instantiating \(E\) with the standardized primitive of AES [AES01].
- A specialized set of degree-7 constraints for proving AES inside QuickSilver.
- Customized PRG-based commitment schemes for committing to pseudorandom values, which are cheaply instantiated using AES.

<sup>11</sup> VOLE stands for vector oblivious linear evaluation.

<!-- PDF page 5 -->

This document also specifies alternative variants for security categories 1, 3 and 5, called FAEST-EM, based on the Even-Mansour construction, which improve performance through a less standard use of either AES or its precursor Rijndael.

*Hardness assumptions.* Other than the encryption algorithm \(E\), the security of FAEST relies on the security of the VOLEitH construction and of the QuickSilver protocol. Since the first is constructed only from symmetric-key primitives (PRGs and hash functions), and the second is information-theoretically secure, the EUF-CMA security of FAEST does not require any number theoretic or other structured hardness assumptions. As mentioned above, our security proofs also rely on the random oracle model; while this is an idealized model, it is widely accepted in the cryptographic community as a reasonable way to model security when other methods are not available.

In FAEST-EM, one-wayness of the function \(E\) is based on the Even-Mansour construction, which requires the assumption that \(\mathsf{AES}_x(k) \oplus k\) is hard to invert, where \(x\) is a *public* AES key and \(k\) a *secret* input to the block cipher. Additionally, to optimize the PRG-based commitments, FAEST-EM relies on an assumption related to the collision-resistance of \(2\lambda\)-bit AES outputs, where \(\lambda\) is the security parameter.

*Outline of this document.* Section 2 provides a detailed overview of FAEST, the VOLEitH tool and the QuickSilver proof system. In Section 3, we present the main FAEST and FAEST-EM parameter sets, and some preliminaries for this document: the notation, the data types and their conversions, and the elementary cryptographic primitives. Section 4 describes two additional components: the AES and Rijndael algorithms and universal hashing algorithms.

After these introductory sections, the document specifies the FAEST signature algorithm. Section 5 specifies the VOLEitH construction. Section 6 specifies how these components are used to generate the VOLE correlations, using a CRT-based approach to create masks. Section 7 specifies the computation of the zero-knowledge proof for the AES and Rijndael circuits used in FAEST and FAEST-EM. Section 8 specifies the key generation, signing and verification algorithms.

The final part of this document analyses the FAEST signature algorithm. Section 9 provides the performance results of the implementations. Section 10 provides both a formal proof as well as an analysis of the concrete attacks that are relevant to the building blocks of FAEST. Section 11 discusses the advantages and limitations provided by the algorithm.

### 1.1 Changelog

FAEST version 3 incorporates several tweaks to improve performance and security:

- A new method for committing to \(\lambda\)-bit VOLE masks used to mask the QuickSilver check based on the Chinese remainder theorem. This reduces the signature size penalty from committing to the masks.
- To take advantage of the above, we now prove AES with a set of degree-7 constraints and a meet-in-the-middle strategy, compared with the previous (more complex) degree-3 constraints based on finite field norms. This leads to a smaller witness, reducing signatures sizes.
- The new VOLE mask commitment requires a different \(\mathsf{VOLEHash}\) check, which now computes 4 linear combinations over \(\mathbb{F}_{2^\lambda}\). The analysis of this check requires a new security proof for the KOS OT extension consistency check [KOS15].
- The IV is now derived as \(\mathsf{iv} = \mathsf{H}_4(\mathsf{iv}^{\mathsf{pre}} \Vert \mu)\) instead of \(\mathsf{iv} = \mathsf{H}_4(\mathsf{iv}^{\mathsf{pre}})\), where \(\mu\) is the hash of the message and public key. This avoids a possible multi-target attack on the GGM tree leaf commitments.

<!-- PDF page 6 -->

- The first Fiat-Shamir hash function takes \(\mathsf{iv}^{\mathsf{pre}}\) as input, not \(\mathsf{iv}\). The previous version of the spec was inconsistent on this aspect, but using \(\mathsf{iv}^{\mathsf{pre}}\) prevents malleability attacks based on collisions in the 128-bit IV, giving conjectured strong unforgeability.
- The \((\tau, w_{\mathsf{grind}}, T_{\mathsf{open}})\) parameters defining each instance have been tuned to further optimize signature sizes and verification time.
- The architecture-specific implementation now also supports AArch64.

We have additionally updated both the classical and quantum security proofs to reflect the changes, and fixed a number of minor bugs in the previous proofs.

**Acknowledgements.** We used AI tools (Claude Opus 5 and Fable 5, and GPT-5.6) as an aid for writing parts of this document, and for helping to develop, check and debug proofs and implementations. All content was verified by the authors, who take full responsibility for its correctness.

## 2 Overview of Algorithms

This section gives a high-level overview of the main algorithms used for the FAEST signature scheme.

### 2.1 VOLE and VOLE-in-the-Head

Let \(\lambda\) be the security parameter. FAEST uses *VOLE correlations* over the finite field \(\mathbb{F}_{2^\lambda}\) as a form of linearly homomorphic commitment scheme. A VOLE (vector oblivious linear evaluation) correlation of length \(\ell\) is defined by a set of random bits \(u_i \in \mathbb{F}_2\) and random field elements \(v_i \in \mathbb{F}_{2^\lambda}\), together with a random global key \(\varDelta \in \mathbb{F}_{2^\lambda}\) and local keys \(q_i \in \mathbb{F}_{2^\lambda}\), such that:<sup>12</sup>

\[
q_i = u_i \cdot \varDelta + v_i \qquad \text{for } i = 0, \ldots, \ell - 1. \tag{1}
\]

The values \(u_i\) and \(v_i\) should be known only to the prover (in FAEST, the signer), while \(q_i\) and \(\varDelta\) should be given to the verifier.

This can be seen as committing the prover to the random bits \(u_i\) via a linearly homomorphic commitment scheme. The scheme is hiding, because the random \(v_i\) mask \(u_i\) in the verifier’s values \(q_i\), and the scheme is binding, because opening to a different value \(u'_i\) requires the prover to come up with a tag \(v'_i = q_i - u'_i \varDelta\), but then the prover would have successfully guessed \(\varDelta = (v_i - v'_i)/(u'_i - u_i)\), which can only happen with probability \(2^{-\lambda}\). The linearity of Equation (1) implies that the commitments are linearly homomorphic, a particularly useful property for building efficient zero-knowledge proofs [WYKW21, YSWW21, BMRS21].

A VOLE correlation can be created with a secure two-party protocol [BCGI18, BCG<sup>+</sup>19, WYKW21, Roy22]; in FAEST, however, since we want to obtain zero-knowledge proofs and signatures that are publicly verifiable, we instead use the VOLEitH technique [BBD<sup>+</sup>23]. Here, the prover first generates its values \(u_i, v_i\) and commits to them using a special type of *VOLE commitment*. The commitment is set up such that the verifier can later send to the prover the random key \(\varDelta\), after which, the prover can send an opening that allows the verifier to learn its \(q_i\) values, satisfying Equation (1), and nothing more.

*Note.* It is important that \(\varDelta\) is only given to the signer *after* running the main steps of the zero-knowledge proof, since as soon as \(\varDelta\) is known, the binding property of the homomorphic commitments is trivially broken.

<sup>12</sup> This is technically a *subfield VOLE*, since the \(u_i\)’s are restricted to be in \(\mathbb{F}_2\), a subfield of \(\mathbb{F}_{2^\lambda}\).

<!-- PDF page 7 -->

**Generating VOLE Commitments.** Instead of directly generating VOLE correlations over \(\mathbb{F}_{2^\lambda}\), VOLEitH first generates \(\tau\) VOLE instances over smaller fields, where \(\tau\) is a tunable parameter giving a tradeoff between signature size and speed. We use \(\tau_1\) small VOLE instances of bit length \(k\) and \(\tau_0 = \tau - \tau_1\) instances of bit length \(k - 1\), where the parameters are chosen such that

\[
\tau_1 k + \tau_0 (k - 1) = \lambda - w_{\mathsf{grind}},
\]

for a small grinding parameter \(w_{\mathsf{grind}}\) (see ‘Challenge Grinding’ below). This ensures that, if the small VOLEs are set up such that the signer is committed to the *same* \(\mathbf{u}\) vector in each instance, then they can be combined to build a VOLE correlation with a \((\lambda - w_{\mathsf{grind}})\)-bit key, which is later lifted to \(\mathbb{F}_{2^\lambda}\).

In the following, we use \(k\) to denote the bit-length of the small field (which will be either \(k_0\) or \(k_1\)) and let \(N = 2^k\).

*All-but-One Vector Commitments.* The main building block of our VOLEitH approach is the technique of committing to a vector of \(N\) pseudo-random seeds by deriving them from a tree of length-doubling PRGs. This is also known as the GGM construction, which builds a puncturable PRF from a PRG [GGM84, KPTZ13, BW13, BGI14]. This can be used to build an *all-but-one vector commitment scheme*, where the signer commits to \(N\) seeds by sending a single hash value, and can later open \(N - 1\) of them with only \(O(\log N)\) communication. In what follows, we describe a variant that yields a batch of \(\tau\) all-but-one vector commitments.

The idea of the construction is to build a complete binary tree with \(L\) leaves, where, starting at the root node with a random seed \(r\), the two children of any node are defined by evaluating the parent seed with a length-doubling PRG that outputs two new seeds. After expanding the tree, we obtain \(L\) leaf values, \(k_i\), each of which is used as randomness in a \(\mathsf{LeafCommit}\) algorithm, to derive a new value \(\mathsf{sd}_i\) and commitment \(\mathsf{com}_i\). The seed \(\mathsf{sd}_i\) is the \(i\)-th committed seed, which will later be expanded and used as part of a small-field VOLE, while \(\mathsf{com}_i\) serves as a commitment to the seed. Finally, to create a succinct commit to all of the seeds, the signer applies a hash function (modelled as a random oracle) to all the \(\mathsf{com}_i\)’s.

We view the above as a commitment to \(\tau\) vectors of length \(N\), where \(L = \tau \cdot N\), by partitioning the leaves into \(\tau\) consecutive blocks of size \(N\), so that the \(j\)-th entry of the \(i\)-th committed vector is the leaf at index \(i \cdot N + j\).

To open all-but-\(\tau\) of the seeds, the signer defines the set of tree nodes \(S\) such that the leaves that are descendants of any node in \(S\) correspond exactly to the \(L - \tau\) seeds to be opened. The signer then sends over the nodes in \(S\) to the verifier, together with the leaf commitment values \(\mathsf{com}_i\) for the \(\tau\) *unopened* nodes. The verifier can then reconstruct exactly the \(L - \tau\) seeds. Furthermore, by recomputing the \(\mathsf{LeafCommit}\) values for the leaves it knows, it can check the original commitment by recomputing the hash of all leaf commitments.

We note that the size of the set \(S\) varies depending on the positions of the unopened nodes. If \(\tau = 1\), \(S\) consists of the siblings of all nodes on the path from the root to the unopened leaf (excluding the root node), so has size \(\lceil \log L \rceil\). In general, when \(\tau > 1\), the size of the opening depends on how much overlap there is among the paths to the unopened leaves; the more overlap there is, the smaller \(S\) gets.

*Optimization 1: Rejection Sampling for the Opening.* In the FAEST interactive argument, the \(\tau\) unopened indices are sampled as a random challenge by the verifier. To reduce the size of \(S\), we have the prover reject the challenge whenever the opening size exceeds a certain threshold, \(T_{\mathsf{open}}\), and request a new challenge from the verifier. Note that, after

<!-- PDF page 8 -->

applying Fiat-Shamir, this rejection is done entirely by the prover, by incrementing a counter and computing a new hash value for each attempt at obtaining a challenge.

This modification allows to significantly reduce the opening size, at a small extra cost of the prover computing some additional hash values. Furthermore, despite the apparent reduction in the size of the challenge space, this optimization does not reduce the security of FAEST. Challenges are still sampled from the same domain as before, but some challenges are now always rejected, which makes forgery only more difficult. Even if the prover can predict ahead of time which challenges will be rejected, it still has to recompute the hash value for each challenge attempt, and each such attempt has exactly the same chance of being a “bad” challenge (that is, one that allows it to cheat) as previously.

*Optimization 2: Challenge Grinding.* In addition to rejecting challenges with large openings, FAEST requires the last \(w_{\mathsf{grind}}\) bits of the final Fiat–Shamir challenge to be zero; the signer repeatedly increments a counter and rehashes until this holds. Since any forger must perform the same \(2^{w_{\mathsf{grind}}}\) expected hash evaluations per attempt, this proof-of-work allows reducing the number of challenge bits that determine the VOLE keys \(\varDelta_i\) from \(\lambda\) to \(\lambda - w_{\mathsf{grind}}\), which lowers the cost of the GGM trees without changing security.

*Optimization 3: PRG-Based Leaf Commitments.* In version 1 of FAEST, the leaf commitments were computed using the SHAKE hash function. Because of the large number of leaves, this turned out to be one of the dominant costs in signing and verification time. To reduce this cost, instead of using SHAKE, we use PRG-based commitments, which can be instantiated efficiently with AES. We propose two instantiations, which (simplifying slightly) are as follows:

\[
\begin{aligned}
\mathsf{LeafCommit}_u(r) &= (\mathsf{sd}, c) = (\underbrace{\mathsf{PRG}_{4\lambda}(r)[0]}_{=\mathsf{sd}},\, \mathsf{sd} \cdot u + \mathsf{PRG}_{4\lambda}(r)[1..3]) \\
\mathsf{LeafCommit}(r) &= (\mathsf{sd}, c) = (r,\, \mathsf{PRG}_{2\lambda}(r))
\end{aligned}
\]

In the first version, the committed seed is the first \(\lambda\)-bit block of a 4-block output of a PRG applied to the randomness \(r\). The commitment, \(c\), which can be seen as a variant of Naor’s commitment [Nao91, MRZ15], uses a public, random \(3\lambda\)-bit string \(u\), then performs an \(\mathbb{F}_{2^{3\lambda}}\) field multiplication of \(\mathsf{sd}\) with \(u\), before XORing with the remaining randomness output by the PRG. The commitment is easily seen to be computationally hiding, due to the pseudorandomness of the PRG. The construction is also statistically binding, because finding two openings \(r, r'\) that are valid for the same \(c\) would imply

\[
\mathsf{sd} \cdot u + \mathsf{PRG}(r) = \mathsf{sd}' \cdot u + \mathsf{PRG}(r')
\]

and hence, \(u = (\mathsf{PRG}(r') - \mathsf{PRG}(r))/(\mathsf{sd}' - \mathsf{sd})\). Since \(r, r'\) are each \(\lambda\) bits long, and entirely determine \(\mathsf{sd}, \mathsf{sd}'\), this leaves only \(2^{2\lambda}\) possible values of \(u\) for which such a binding break exists. Hence, if \(u\) is a uniform \(3\lambda\)-bit string, the PRG is perfectly binding except with probability \(2^{-\lambda}\).

In the second version, the commitment to seed \(r\) is simply a \(2\lambda\) bit PRG output applied to \(r\). This results in a more efficient and smaller commitment, but now relies on the hardness of finding two different \(\lambda\)-bit seeds that map to the same \(2\lambda\) PRG output. While there are no known attacks better than standard collision attacks when instantiating the PRG with AES, this is a slightly non-standard assumption.<sup>13</sup> We use this version in the FAEST-EM variants.

The formal pseudocode for the batch vector commitment and leaf commitment procedures is given in Section 5.2, and their security is analyzed in Section 10.5.

<sup>13</sup> In our security proofs, we actually rely on a slight strengthening of collision resistance, where it must be hard to even find a PRG image for which a collision exists, without necessarily knowing the colliding preimages; see Definition 10.13 in Section 10.

<!-- PDF page 9 -->

*From Batch Vector Commitments to VOLE.* An all-but-one vector commitment of length \( N = 2^k \) can be used to obtain a *VOLE commitment* in a finite field \( \mathbb{F}_{2^k} \). If the signer holds \( N \) committed seeds \( \mathsf{sd}_0, \ldots, \mathsf{sd}_{N-1} \), it first expands them using a PRG, to obtain \( N \) strings \( \mathbf{r}_0, \ldots, \mathbf{r}_{N-1} \in \{0,1\}^\ell \). Then, it computes, in \( \mathbb{F}_{2^k} \),

\[
\mathbf{u} = \sum_{i=0}^{N-1} \mathbf{r}_i, \quad \mathbf{v} = \sum_{i=0}^{N-1} i \cdot \mathbf{r}_i
\]

where \( i \) is encoded as an element of \( \mathbb{F}_{2^k} \).

To see how this can be used to get a VOLE correlation, consider a verifier who later learns seeds \( \mathsf{sd}_i \) for all \( i \ne j^* \), for some index \( j^* \in \{0, \ldots, N-1\} \) (viewed as an \( \mathbb{F}_{2^k} \) element). The verifier can compute

\[
\begin{aligned}
\mathbf{q} &= \sum_{i=0}^{N-1} (j^* - i) \cdot \mathbf{r}_i \\
&= j^* \cdot \sum_{i=0}^{N-1} \mathbf{r}_i - \sum_{i=0}^{N-1} i \cdot \mathbf{r}_i \\
&= j^* \cdot \mathbf{u} - \mathbf{v}
\end{aligned}
\]

giving the desired VOLE in \( \mathbb{F}_{2^k} \). This step is specified in Section 5.4, which uses an optimized divide-and-conquer algorithm for computing \( \mathbf{u}, \mathbf{v} \) and \( \mathbf{q} \) with fewer XOR operations.

*From \( \tau \) Small VOLEs to One Big VOLE.* After creating the batch vector commitments, the signer has \( \tau \) random pairs \( (\mathbf{u}_i, \mathbf{V}_i) \), making up its side of the small-field VOLE correlations. Next, the signer must send correction values so that the VOLEs can be fixed to use the *same* \( \mathbf{u} \) value, say, \( \mathbf{u}_0 \), by sending \( \mathbf{c}_i = \mathbf{u}_i - \mathbf{u}_0 \), for \( i = 1 \) to \( \tau - 1 \). This allows the verifier to later adjust its output so that all VOLE relations hold with respect to \( \mathbf{u}_0 \).

Denote the corrected VOLEs as \( (\mathbf{u}, \mathbf{V}_i) \) for \( i = 0, \ldots, \tau - 1 \), where we now view \( \mathbf{V}_i \) as a matrix in \( \{0,1\}^{\ell \times k} \), instead of a vector in \( \mathbb{F}_{2^k}^\ell \). When the VOLEs are eventually opened, the verifier will learn \( (\varDelta_i, \mathbf{Q}_i) \) such that

\[
\mathbf{Q}_i = \mathbf{V}_i + \Big( \delta_0 \cdot \mathbf{u} \cdots \delta_{k-1} \cdot \mathbf{u} \Big)
\]

where \( \delta_0, \ldots, \delta_{k-1} \) is the bit decomposition of \( \varDelta_i \).

Once this has been done, the parties concatenate the \( \tau \) VOLE instances, forming the \( \ell \times (\lambda - w_{\mathsf{grind}}) \) matrices

\[
\mathbf{V} = \Big( \mathbf{V}_0 \cdots \mathbf{V}_{\tau-1} \Big), \quad \mathbf{Q} = \Big( \mathbf{Q}_0 \cdots \mathbf{Q}_{\tau-1} \Big),
\]

while the bits of \( \varDelta_0, \ldots, \varDelta_{\tau-1} \) are concatenated into \( \varDelta \in \mathbb{F}_2^{\lambda - w_{\mathsf{grind}}} \). Applying a fixed, public linear map (coming from the CRT-based construction described next) to \( \varDelta \) and to each row of \( \mathbf{V} \) and \( \mathbf{Q} \) lifts these to elements of \( \mathbb{F}_{2^\lambda} \), after which we have the VOLE relation \( \mathbf{Q}[i] = \mathbf{V}[i] + \mathbf{u}[i] \cdot \varDelta \) over \( \mathbb{F}_{2^\lambda} \).

**More Efficient Generation of VOLE Masks with CRT.** The VOLE correlations described so far commit the signer to random *bits* \( u_i \in \mathbb{F}_2 \). In addition to these, the ZK proof and the VOLE consistency check (described below) require a small number of VOLE *masks*: correlations \( \bar{q}_m = \bar{v}_m + \bar{u}_m \cdot \varDelta \), where \( \bar{u}_m \) is uniform over the whole field \( \mathbb{F}_{2^\lambda} \). Previous versions of FAEST assembled each mask bit-by-bit from \( \lambda \) rows of the subfield VOLE, so that each of the \( \lambda \) bits of \( \bar{u}_m \) required its own \( \tau - 1 \) correction bits, adding \( (\tau - 1)\lambda \) bits to the signature per mask.

<!-- PDF page 10 -->

In this version, we instead compute shares of the product \( \bar{u}_m \cdot \varDelta \) directly, using a multiplication algorithm based on the Chinese remainder theorem (CRT) for polynomials over \( \mathbb{F}_2 \). Viewing \( \bar{u}_m \) and \( \varDelta \) as binary polynomials, it suffices to obtain shares of the products of their residues modulo sufficiently many pairwise coprime, low-degree moduli. The key observation is that the small-field VOLEs already provide many of these residues for free: by representing the field of the \( i \)-th small VOLE instance as \( \mathbb{F}_2[x]/(M_i(x)) \), for distinct irreducible polynomials \( M_i \), the \( i \)-th instance directly yields shares of \( (\bar{u}_m \bmod M_i) \cdot (\varDelta \bmod M_i) \), with the small-VOLE challenge \( \varDelta_i \) now playing the role of \( \varDelta \bmod M_i \). These \( \tau \) residues determine only around half of the coefficients of the product, so the remaining residues, taken with a set of additional low-degree moduli, are computed via a small bilinear circuit containing \( n_{\mathsf{mult}} \approx 2.5\lambda \) AND gates. Each AND gate is evaluated with a hashing technique inspired by free-XOR garbling [KS08], which reuses the first \( \lambda \) witness rows of the VOLE and requires just one correction bit per mask. Overall, this reduces the cost of each mask from \( (\tau - 1)\lambda \) correction bits down to \( n_{\mathsf{mult}} \), a saving of 4–12\( \times \) depending on the parameter set. The details of the construction are given in Section 6, with additional details describing precomputed tables to assist with CRT multiplication in Appendix B.

**VOLE Consistency Check.** Finally, we need a way of ensuring that the signer does not cheat when sending the correction values, either for the witness or for the mask commitments. To prevent this, the verifier challenges the signer to open a random, linear universal hash function applied to the committed values. The hash function, \( \mathsf{VOLEHash} \), is linear over \( \mathbb{F}_{2^\lambda} \) and is applied to the \( \ell \) committed witness bits (embedded into \( \mathbb{F}_{2^\lambda} \)), together with the \( d_{\mathsf{zk}} - 1 \) full-field masks used in the ZK proof. The signer computes the hash \( \widetilde{\mathbf{u}} \) of its committed values and the hash \( \widetilde{\mathbf{V}} \) of the corresponding VOLE tags, which are then bound into the next Fiat–Shamir challenge. After the VOLEs are opened, the verifier computes the hash \( \widetilde{\mathbf{Q}} \) of its keys and checks that the VOLE relation still holds between \( \widetilde{\mathbf{u}}, \widetilde{\mathbf{V}} \) and \( \widetilde{\mathbf{Q}} \). To preserve zero-knowledge, we incorporate additional mask values into the hash.

Compared with previous versions of FAEST, which used a check over \( \mathbb{F}_2 \) based on SoftSpokenOT [Roy22], the new check is applied directly to the \( \mathbb{F}_{2^\lambda} \) VOLE correlations. This check is now essentially the same as the consistency check in the KOS OT extension protocol [KOS15], however, the original KOS security proof was shown to be broken, and only a very weak security bound was previously known [Dia22]. We show that if the hash output is increased to \( 4\lambda \) bits, we obtain \( \lambda \)-bit security and can extract consistent VOLE commitments over \( \mathbb{F}_{2^\lambda} \). One catch is that we cannot ensure the committed witness elements are all *bits*, and we need to add some additional constraints into the ZK proof stage to check that.

*Padding.* The above description assumes \( \mathbf{u} \) is of length \( \ell \) bits, the same as the extended witness for the OWF relation. In \( \mathsf{FAEST} \), we actually run the VOLE commitment on length \( \hat{\ell} = \ell + n_{\mathsf{mask}} \cdot d_0 \), where the additional \( n_{\mathsf{mask}} \cdot d_0 \) rows are used to derive \( n_{\mathsf{mask}} = d_{\mathsf{zk}} + 3 \) masks in \( \mathbb{F}_{2^\lambda} \). In the ZK proof, the first \( \ell \) rows of the VOLE are used to commit to the extended witness, and the first \( d_{\mathsf{zk}} - 1 \) of the extra masks are used to mask the responses of the ZK check. The last four masks are used to mask the \( 4\lambda \)-bit output of the VOLE consistency check.

### 2.2 ZK Proof Phase Using QuickSilver

After setting up the VOLE correlation, the next step in FAEST is for the signer to run a variant of the QuickSilver proof system, to prove knowledge of the secret one-way function key used to generate the public key. QuickSilver, by Yang, Sarkar, Weng and

<!-- PDF page 11 -->

Wang [YSWW21], is an interactive zero-knowledge proof system that uses VOLE, building upon the line-point zero-knowledge paradigm of Dittmer et al. [DIO21]. As QuickSilver is interactive, it is described here as a protocol executed between two parties: a prover and a verifier. When integrated into the non-interactive \( \mathsf{FAEST} \) signature scheme, these roles will be played by the signer and the verifier, respectively.

QuickSilver assumes a VOLE setup, where the prover holds random \( u_i \in \mathbb{F}_2, v_i \in \mathbb{F}_{2^\lambda} \) and verifier holds a random key \( \varDelta \in \mathbb{F}_{2^\lambda} \), and \( q_i = u_i \cdot \varDelta + v_i \). Given this, the QuickSilver proof that we compute in the \( \mathsf{FAEST} \) algorithm proceeds in three main stages.

**Witness extension.** The prover takes the secret key \( \mathsf{sk} = k \), which is the witness for the QuickSilver relation, as well as the public input \( \mathsf{pk} = (x, y) \) and executes the AES operations required to compute \( E_k(x) \). During this execution, certain bits related to the S-box inputs and outputs are recorded into an *extended witness*, called \( \boldsymbol{w} \in \mathbb{F}_2^\ell \). (The exact bits that are recorded are specified in Section 7.6.)

The prover then commits to the extended witness by sending \( \boldsymbol{d} = \boldsymbol{u} + \boldsymbol{w} \) to the verifier, where \( \boldsymbol{u} \in \mathbb{F}_2^\ell \) is the vector of the prover’s \( u_i \) values. This allows the verifier to update its VOLE outputs and learn \( q_i' := q_i + d_i \cdot \varDelta = v_i + u_i \cdot \varDelta \).

**Evaluating Constraints.** Next, the parties want to evaluate various, low-degree constraints on the committed witness. Let the constraints be determined by functions \( f_1, \ldots, f_C \), where each function can be represented as a degree-\( d \) circuit, and the goal of the proof is to show that for all \( i \),

\[
f_i(w_0, \ldots, w_{\ell-1}) = 0
\]

To evaluate a constraint function, the parties will evaluate its circuit description in a gate-by-gate manner. Recall that linear operations can be applied to VOLE commitments without any interaction, thanks to linearity of the VOLE relation; therefore, addition gates are straightforward. To handle multiplication gates, the prover views its VOLE outputs \( (u_i, v_i) \) as the coefficients of a degree-1 polynomial, \( \rho_i(X) = u_i X + v_i \). Then, multiplying two VOLE commitments is done by just multiplying the polynomials, obtain a *degree-2* output \( \rho_i(X)\rho_j(X) \). Meanwhile, the verifier’s \( q_i \) value equals \( \rho_i(\varDelta) \), so the verifier can multiply two VOLE values \( q_i \) and \( q_j \) by simply computing \( q_i \cdot q_j = \rho_i(\varDelta) \cdot \rho_j(\varDelta) \).

This process can continue up to higher degrees, by allowing the degree of the prover’s polynomials to grow. One thing we have to take of is that when adding two polynomials of different degrees, they must first be aligned to have the same degree, such that the “message” is always stored in the highest coefficient.

In FAEST, we use a maximum degree of \( d_{\mathsf{zk}} = 7 \). We also use a slight extension of the above, where we don’t just do addition and multiplication of witness values over \( \mathbb{F}_2 \), but will at times lift the committed witness and obtain commitments to \( \mathbb{F}_{2^8} \) elements, embedded in \( \mathbb{F}_{2^\lambda} \).

**Proving Constraints (Challenge/Response).** After evaluating the \( C \) constraint functions, the prover wants to show that each constraint evaluates to zero. The verifier first sends a random challenge, which can be thought of as a random vector \( \boldsymbol{r} \in \mathbb{F}_{2^\lambda}^C \). This is used to define a single, combined constraint:

\[
\hat{f} = \sum_i \boldsymbol{r}_i \cdot p_i(X) = 0
\]

Both parties can apply this linear combination to their respective values (polynomials for the prover, or evaluations for the verifier) to obtain a single constraint polynomial to

<!-- PDF page 12 -->

be checked. Note that since we’re working over a field, it holds that if any of the original constraints \( f_i \) were incorrect, then \( \hat{f} \) is also incorrect, except with probability at most \( 2^{-\lambda} \).

Now, to prove correctness of the degree-\( d_{\mathsf{zk}} \) constraint \( \hat{f} \), the prover could just send over the coefficients \( (a_0, \ldots, a_{d_{\mathsf{zk}}}) \) of its polynomial, at which point the verifier can check that \( a_{d_{\mathsf{zk}}} = 0 \) and \( \sum a_i \varDelta^i \) matches with the evaluation point it computed. If the constraint was incorrect, then a cheating prover can only pass this check with probability \( d_{\mathsf{zk}}/2^\lambda \), since there are at most \( d_{\mathsf{zk}} \) possible values of \( \varDelta \) for which the check can pass, each corresponding to a root of the polynomial with coefficients \( (a_0 + a_0', \ldots, a_{d_{\mathsf{zk}}} + a_{d_{\mathsf{zk}}}') \), where the \( a_i' \)s are the coefficients sent by a cheating prover.

Combining the soundness of this check with the random linear combination, we obtain an overall soundness error of \( 2^{-\lambda} + d_{\mathsf{zk}} \cdot 2^{-\lambda} \).

*Using Universal Hashes as a Random Linear Combination.* Similarly to the VOLE check, instead of having the verifier choose \( C \) random coefficients for its challenge, we use a universal hash function. This hash must be linear over \( \mathbb{F}_{2^\lambda} \), and allows for a smaller challenge size while preserving the \( \approx 2^{-\lambda} \) failure probability of the naive method.

*Adding Zero-Knowledge.* The QuickSilver protocol adds one more component to the constraint check in order to guarantee the zero-knowledge property of the protocol. Indeed, revealing \( (a_0, \ldots, a_{d_{\mathsf{zk}}}) \) to the verifier leaks information about the circuit values used to compute them. To prevent this, the prover uses \( d_{\mathsf{zk}} - 1 \) of the random field masks \( (\bar{u}_m, \bar{v}_m) \) generated in the CRT-based mask generation phase. Each mask is a VOLE correlation whose committed value \( \bar{u}_m \) is *uniform* over \( \mathbb{F}_{2^\lambda} \), and is used to mask one of the \( a_i \) coefficients. Because there are effectively only \( d_{\mathsf{zk}} - 1 \) unknown degrees of freedom for the verifier (who knows its evaluation point as well as \( a_{d_{\mathsf{zk}}} = 0 \)), \( d_{\mathsf{zk}} - 1 \) masks suffice to ensure zero-knowledge.

### 2.3 Putting Things Together

In FAEST, VOLE commitments and QuickSilver are combined to form a 3-challenge (or 7-message) interactive argument, for proving knowledge of the one-way function preimage. This flow is illustrated in Figure 2.1

**Transforming the Argument to a Non-Interactive Signature Scheme.** To obtain the final signature scheme, we apply the Fiat-Shamir transformation to make the argument non-interactive, using a hash function (modelled as a random oracle). This begins by computing an initial hash \( \mu \) of the message being signed and other public information. Then, the prover runs the protocol, but instead of receiving challenges from the verifier, computes:

\[
\mathsf{chall}_i = \mathsf{H}(\mathsf{chall}_{i-1} \Vert \mathsf{msg}_i)
\]

where \( \mathsf{msg}_i \) is the previous message sent by the prover, and we define \( \mathsf{chall}_0 := \mu \).

Finally, the prover could define the signature on \( m \) to be the tuple \( (\mathsf{msg}_1, \mathsf{msg}_2, \mathsf{msg}_3, \mathsf{msg}_4) \), allowing the verifier to reconstruct all challenges and check the transcript. Instead, we actually define the signature in a slightly more compact way, as \( (\mathsf{msg}_1', \mathsf{msg}_2', \mathsf{msg}_3, \mathsf{msg}_4, \mathsf{chall}_3) \), where \( \mathsf{msg}_1' \) and \( \mathsf{msg}_2' \) are certain substrings of \( \mathsf{msg}_1 \) and \( \mathsf{msg}_2 \), together with a 128-bit salt and the 32-bit counter used for the rejection sampling of \( \mathsf{chall}_3 \). This still works, because the missing information in \( \mathsf{msg}_1 \) and \( \mathsf{msg}_2 \) can be reconstructed given \( \mathsf{chall}_3 \) and the VOLE opening, \( \mathsf{msg}_4 \). Thus, the verifier can still reconstruct a complete transcript, and check that \( \mathsf{chall}_3 \) matches with the challenge from that transcript to ensure soundness.

<!-- PDF page 13 -->

**Fig. 2.1:** Interactive argument used in FAEST

> **[Figure description]** Message-flow diagram between two parties, **Prover** (left) and **Verifier** (right). Seven horizontal arrows, in order from top to bottom, followed by a final verifier action:
>
> | Step | Direction | Label |
> | --- | --- | --- |
> | 1 | Prover → Verifier | VOLE commitment |
> | 2 | Verifier → Prover | \( \mathsf{chall}_1 \) |
> | 3 | Prover → Verifier | VOLE check response + witness commitment |
> | 4 | Verifier → Prover | \( \mathsf{chall}_2 \) |
> | 5 | Prover → Verifier | ZK constraints response |
> | 6 | Verifier → Prover | \( \mathsf{chall}_3 \) |
> | 7 | Prover → Verifier | VOLE opening |
>
> After the last arrow, on the Verifier side: "check VOLE and ZK constraints".

## 3 Main Parameters and Building Blocks

### 3.1 FAEST and FAEST-EM Parameter Sets

We let \( \lambda \) denote the computational security parameter. In this section, we describe parameter sets for \( \mathsf{FAEST} \)-\( \lambda \) and \( \mathsf{FAEST\text{-}EM} \)-\( \lambda \) for \( \lambda \in \{128, 192, 256\} \) (categories \( \{1, 3, 5\} \)).

To reduce the number of parameters explicitly passed to the algorithms that require them, we define the following main parameter structure given to all algorithms:

\[
\mathtt{param} := (\lambda, \tau, w_{\mathsf{grind}}, T_{\mathsf{open}}, n_{\mathsf{leafcom}}, \ell, d_{\mathsf{zk}})
\]

These parameters, described in Table 3.1, are sufficient to determine the signature size and all other parameters in any given \( \mathsf{FAEST} \) or \( \mathsf{FAEST\text{-}EM} \) instance. All parameter sets use \( d_{\mathsf{zk}} = 7 \).

*Signature size.* Given the main parameters, the signature size (in bits) can be calculated as follows.

\[
\begin{aligned}
\mathrm{size} = {} & \underbrace{\tau \cdot \ell}_{\substack{\text{corrections } \mathbf{c}_i \\ + \text{ witness com. } \mathbf{d}}} + \underbrace{n_{\mathsf{mask}} \cdot \bar{n}_{\mathsf{mult}}}_{\text{gate corrections } \mathbf{c}_{\mathsf{mult}}} + \underbrace{4\lambda}_{\substack{\text{VOLE check} \\ \text{response } \widetilde{\mathbf{u}}}} + \underbrace{(d_{\mathsf{zk}} - 1)\lambda}_{\substack{\text{ZK check} \\ \text{response } \tilde{a}_1, \ldots, \tilde{a}_{d_{\mathsf{zk}}-1}}} \\
& + \underbrace{T_{\mathsf{open}} \cdot \lambda + n_{\mathsf{leafcom}} \lambda \tau}_{\text{GGM tree opening}} + \underbrace{\lambda}_{\mathsf{chall}_3} + \underbrace{128}_{\mathsf{iv}^{\mathsf{pre}}} + \underbrace{32}_{\mathsf{ctr}}
\end{aligned}
\]

Every term above is a multiple of 8, so the signature is exactly size/8 bytes long. Note that \( \mathbf{c}_{\mathsf{mult}} \) explicitly already carries some padding, since \( \bar{n}_{\mathsf{mult}} \) pads its row length \( n_{\mathsf{mult}} \) up to an exact number of bytes.

#### 3.1.1 Additional Parameters

<!-- PDF page 14 -->

| Parameter | Description |
| --- | --- |
| \( \lambda \) | Security parameter in \( \{128, 192, 256\} \) |
| \( \tau \) | Number of small-VOLE instances |
| \( w_{\mathsf{grind}} \) | Grinding parameter: the \( w_{\mathsf{grind}} \) upper bits of the challenge \( \mathsf{chall}_3 \) must be zero |
| \( T_{\mathsf{open}} \) | Threshold for the maximum opening size of the GGM tree |
| \( n_{\mathsf{leafcom}} \) | Number of \( \lambda \)-bit blocks in each leaf commitment |
| \( E_k(x) \) | One-way function used to generate the public key |
| \( \ell \) | Witness length for ZK proof (in bits) |
| \( d_{\mathsf{zk}} \) | 7; maximal degree of the QuickSilver constraints (Section 7) |
| *Derived from the above:* | |
| \( n_{\mathsf{mask}} \) | Number of \( \mathbb{F}_{2^\lambda} \) VOLE masks, \( n_{\mathsf{mask}} := d_{\mathsf{zk}} + 3 \) |
| \( n_{\mathsf{mult}} \) | Number of AND gate corrections in the VOLE mask generation part of \( \mathtt{param}_{\mathsf{VOLE}} \), see Section 6.2 |
| \( \bar{n}_{\mathsf{mult}} \) | Row length of \( \mathbf{c}_{\mathsf{mult}} \) in bits, \( \bar{n}_{\mathsf{mult}} := 8\lceil n_{\mathsf{mult}}/8 \rceil \) |
| \( \hat{\ell} \) | Length of each small VOLE, \( \hat{\ell} := \ell + n_{\mathsf{mask}} \cdot d_0 \) |

**Table 3.1:** Main parameters for FAEST and FAEST-EM

*VOLE and VOLE-in-the-Head.* Table 5.1 details some additional parameters used in the vector commitment and VOLE algorithms in Section 5. We define:

\[
\mathtt{param}_{\mathsf{VOLE}} := \big( \tau_1, \tau_0, k, L, (N_i)_{i \in [0..\tau)}, n_{\mathsf{mult}}, (M_i)_{i \in [0..\tau)}, M_{\mathrm{tree}}, \mathbf{F}, \mathbf{G}, \mathbf{W}_{\mathrm{tree}}, \mathbf{W}_{\mathrm{gate}}, \mathbf{W}_{\mathrm{crt}} \big).
\]

*One-Way Functions and their Parameters.* FAEST uses one-way functions based on the AES standard and its predecessor, Rijndael. For the \( \mathsf{FAEST} \) parameter sets with security levels \( \lambda \in \{128, 192, 256\} \), these are defined using the AES block cipher as follows:

\[
\begin{aligned}
E_{128} : \{0,1\}^{128} \times \{0,1\}^{128} &\to \{0,1\}^{128} \\
(k, x) &\mapsto \mathsf{AES128}_k(x) \\
E_{192} : \{0,1\}^{192} \times \{0,1\}^{128} &\to \{0,1\}^{256} \\
(k, x) &\mapsto \mathsf{AES192}_k(x) \Vert \mathsf{AES192}_k(x \oplus 1) \\
E_{256} : \{0,1\}^{256} \times \{0,1\}^{128} &\to \{0,1\}^{256} \\
(k, x) &\mapsto \mathsf{AES256}_k(x) \Vert \mathsf{AES256}_k(x \oplus 1)
\end{aligned}
\]

For \( \lambda = 192, 256 \), the \( x \oplus 1 \) operation XORs with the 128-bit, little-endian string consisting of a single 1 followed by 127 zeroes. Note that for these settings, one 128-bit AES block does not suffice for one-wayness, since there are likely to be many valid preimages and an adversary can expect to find one with only \( 2^{128} \) block cipher operations.

For \( \mathsf{FAEST\text{-}EM} \), the one-way function is instead based on the Rijndael block cipher with a \( \lambda \)-bit key and \( \lambda \)-bit block size (note that for \( \lambda = 128 \), Rijndael is the same as AES128). This is defined as:

\[
\begin{aligned}
E_{\lambda}^{\mathsf{EM}} : \{0,1\}^{\lambda} \times \{0,1\}^{\lambda} &\to \{0,1\}^{\lambda} \\
(k, x) &\mapsto \mathsf{Rijndael}\text{-}\lambda_x(k) \oplus k
\end{aligned}
\]

Table 3.3 describes some parameters of these one-way functions that are used in the zero-knowledge proof phase. It includes, for example, the number of rounds \( R \) in the block cipher, the block size \( N_{\mathsf{st\text{-}bits}} \), the number of S-boxes in a single encryption block, \( S_{\mathsf{enc}} \), or

<!-- PDF page 15 -->

| Scheme | OWF \( E_k(x) \) | \( \ell \) | \( \tau \) | \( w_{\mathsf{grind}} \) | \( T_{\mathsf{open}} \) | \( n_{\mathsf{leafcom}} \) | \( n_{\mathsf{mult}} \) | sizes (bytes) / pk | sizes (bytes) / sig. |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| \( \mathsf{FAEST\text{-}128s} \) | \( \mathsf{AES128}_k(x) \) | 960 | 11 | 7 | 102 | 3 | 312 | 32 | 4 066 |
| \( \mathsf{FAEST\text{-}128f} \) | \( \mathsf{AES128}_k(x) \) | 960 | 17 | 8 | 108 | 3 | 312 | 32 | 5 170 |
| \( \mathsf{FAEST\text{-}192s} \) | \( \mathsf{AES192}_k(x) \Vert \mathsf{AES192}_k(x \oplus 1) \) | 1728 | 16 | 12 | 162 | 3 | 504 | 48 | 9 410 |
| \( \mathsf{FAEST\text{-}192f} \) | \( \mathsf{AES192}_k(x) \Vert \mathsf{AES192}_k(x \oplus 1) \) | 1728 | 24 | 8 | 163 | 3 | 504 | 48 | 11 738 |
| \( \mathsf{FAEST\text{-}256s} \) | \( \mathsf{AES256}_k(x) \Vert \mathsf{AES256}_k(x \oplus 1) \) | 2208 | 22 | 6 | 225 | 3 | 696 | 48 | 16 626 |
| \( \mathsf{FAEST\text{-}256f} \) | \( \mathsf{AES256}_k(x) \Vert \mathsf{AES256}_k(x \oplus 1) \) | 2208 | 33 | 8 | 229 | 3 | 704 | 48 | 20 856 |
| \( \mathsf{FAEST\text{-}EM\text{-}128s} \) | \( \mathsf{AES128}_x(k) \oplus k \) | 640 | 11 | 7 | 103 | 2 | 312 | 32 | 3 466 |
| \( \mathsf{FAEST\text{-}EM\text{-}128f} \) | \( \mathsf{AES128}_x(k) \oplus k \) | 640 | 17 | 8 | 105 | 2 | 312 | 32 | 4 170 |
| \( \mathsf{FAEST\text{-}EM\text{-}192s} \) | \( \mathsf{Rijndael192}_x(k) \oplus k \) | 1152 | 16 | 8 | 162 | 2 | 504 | 48 | 7 874 |
| \( \mathsf{FAEST\text{-}EM\text{-}192f} \) | \( \mathsf{Rijndael192}_x(k) \oplus k \) | 1152 | 25 | 8 | 171 | 2 | 504 | 48 | 9 818 |
| \( \mathsf{FAEST\text{-}EM\text{-}256s} \) | \( \mathsf{Rijndael256}_x(k) \oplus k \) | 1792 | 22 | 6 | 218 | 2 | 696 | 64 | 14 554 |
| \( \mathsf{FAEST\text{-}EM\text{-}256f} \) | \( \mathsf{Rijndael256}_x(k) \oplus k \) | 1792 | 33 | 8 | 229 | 2 | 704 | 64 | 18 084 |

**Table 3.2:** One-way functions and parameters for the \( \mathsf{FAEST} \)-\( \lambda \) and \( \mathsf{FAEST\text{-}EM} \)-\( \lambda \) variants. \( \ell \) is the number of VOLE correlations required for the ZK proof; \( \tau \) is the number of repetitions; \( k \) (or \( k - 1 \)) is the bit length of the small VOLEs; \( n_{\mathsf{leafcom}} \) is the number of \( \lambda \)-bit blocks in each leaf commitment; and \( n_{\mathsf{mult}} \) is the number of AND gates in the CRT multiplication circuit, which depends on \( (\lambda, \tau, w_{\mathsf{grind}}) \) and therefore may differ between the `s` and `f` variants at the same \( \lambda \) (as it does for \( \lambda = 256 \)).

| Param. / \( \lambda \) | Formula | Description | FAEST / 128 | FAEST / 192 | FAEST / 256 | FAEST-EM / 128 | FAEST-EM / 192 | FAEST-EM / 256 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| \( N_{\mathsf{k}} \) | \( \frac{\lambda}{32} \) | no. 32-bit words in key | 4 | 6 | 8 | 4 | 6 | 8 |
| \( N_{\mathsf{st}} \) | \( 4 \) or \( \frac{\lambda}{32} \) | block size in 32-bit words | 4 | 4 | 4 | 4 | 6 | 8 |
| \( N_{\mathsf{st\text{-}bytes}} \) | \( 4N_{\mathsf{st}} \) | block size in bytes | 16 | 16 | 16 | 16 | 24 | 32 |
| \( N_{\mathsf{st\text{-}bits}} \) | \( 32N_{\mathsf{st}} \) | block size in bits | 128 | 128 | 128 | 128 | 192 | 256 |
| \( \beta \) | \( \lceil \frac{\lambda}{N_{\mathsf{st\text{-}bits}}} \rceil \) | no. message blocks | 1 | 2 | 2 | 1 | 1 | 1 |
| \( R \) | \( \max(N_{\mathsf{k}}, N_{\mathsf{st}}) + 6 \) | no. encryption rounds | 10 | 12 | 14 | 10 | 12 | 14 |
| \( S_{\mathsf{ke}} \) | \( -\frac{\lambda}{8} + 56 + 28 \left\lfloor \frac{\lambda}{256} \right\rfloor \) or 0 | no. S-Boxes in key sch. | 40 | 32 | 52 | 0 | 0 | 0 |
| \( S_{\mathsf{enc}} \) | \( 4 \cdot N_{\mathsf{st}} \cdot R \) | no. S-Boxes in enc. | 160 | 192 | 224 | 160 | 288 | 448 |
| \( \ell_{\mathsf{ke}} \) | \( \lambda + 8S_{\mathsf{ke}} \) | no. witness bits for key sch. | 448 | 448 | 672 | 128 | 192 | 256 |
| \( \ell_{\mathsf{enc}} \) | \( ((R/2) - 1) \cdot N_{\mathsf{st\text{-}bits}} \) | no. witness bits for enc. (\( d_{\mathsf{zk}} = 7 \)) | 512 | 640 | 768 | 512 | 960 | 1 536 |
| \( \ell \) | \( \ell_{\mathsf{ke}} + \beta \ell_{\mathsf{enc}} \) | witness length in bits (\( d_{\mathsf{zk}} = 7 \)) | 960 | 1 728 | 2 208 | 640 | 1 152 | 1 792 |
| \( C \) | \( \ell + 2S_{\mathsf{ke}} + \beta \cdot \frac{1}{2} S_{\mathsf{enc}} + 1 \) | no. constraints (\( d_{\mathsf{zk}} = 7 \)) | 1 121 | 1 985 | 2537 | 721 | 1 297 | 2 017 |

**Table 3.3:** Unified OWF parameters for all instances

in the key schedule, \( S_{\mathsf{ke}} \), as well as an integer \( \beta \in \{1, 2\} \) used to indicate the number of AES blocks according to the security level.

We define the following structure, which is used in the algorithms specific to the one-way function:

\[
\mathtt{param}_{\mathsf{OWF}} := (N_{\mathsf{k}}, N_{\mathsf{st}}, N_{\mathsf{st\text{-}bytes}}, N_{\mathsf{st\text{-}bits}}, \beta, R, S_{\mathsf{ke}}, S_{\mathsf{enc}}, \ell_{\mathsf{ke}}, \ell_{\mathsf{enc}}, \ell, C).
\]

### 3.2 Data Types and Conversions

*Notation.* For integers \( a, b \), we write \( [a, b) = \{a, \ldots, b - 1\} \). For a vector \( \boldsymbol{a} \), \( \boldsymbol{a}[j] \) denotes the \( j \)-th entry and \( \boldsymbol{a}[a..b) \) a sub-vector.

<!-- PDF page 16 -->

*Finite field Arithmetic.* \( \mathsf{FAEST} \) uses finite field arithmetic over \( \mathbb{F}_{2^8} \) (as part of AES)as well as \( \mathbb{F}_{2^\lambda} \) and \( \mathbb{F}_{2^{3\lambda}} \), for each \( \lambda \)-bit security variant. These fields are defined as polynomials over \( \mathbb{F}_2 \), taken modulo an irreducible polynomial \( P \). The irreducible polynomials are taken from a table of low Hamming weight irreducible polynomials [Ser98], which agrees with the AES specification [AES01] for \( P_8 \).

\[
\begin{aligned}
P_8(\alpha) &= \alpha^8 + \alpha^4 + \alpha^3 + \alpha^1 + 1 \\
P_{128}(\alpha) &= \alpha^{128} + \alpha^7 + \alpha^2 + \alpha^1 + 1 \\
P_{192}(\alpha) &= \alpha^{192} + \alpha^7 + \alpha^2 + \alpha^1 + 1 \\
P_{256}(\alpha) &= \alpha^{256} + \alpha^{10} + \alpha^5 + \alpha^2 + 1 \\
P_{384}(\alpha) &= \alpha^{384} + \alpha^{12} + \alpha^3 + \alpha^2 + 1 \\
P_{576}(\alpha) &= \alpha^{576} + \alpha^{13} + \alpha^4 + \alpha^3 + 1 \\
P_{768}(\alpha) &= \alpha^{768} + \alpha^{19} + \alpha^{17} + \alpha^4 + 1
\end{aligned}
\]

An implementation does not necessarily need to support general arithmetic in all of these fields, however. In particular, in the fields \( \mathbb{F}_{2^{3\lambda}} \), we only ever do multiplication between a \( \lambda \)-bit element (where only the lowest \( \lambda \) coefficients are non-zero) and a \( 3\lambda \)-bit element, which can be performed significantly faster than regular multiplication.

*Conversions To/From Bits, Field Elements, Polynomials and Integers.* The following algorithms are used to convert and manipulate finite field elements.

- \( \mathsf{ToField}(\mathbf{x}; k) \): maps \( \mathbf{x} \in \{0,1\}^{nk} \), for \( n \ge 1 \) into a (vector of) field element(s) \( \boldsymbol{x} \in \mathbb{F}_{2^k}^n \) using little-endian ordering.
- \( \mathsf{ToBits}(\boldsymbol{x}; k, n) \): maps \( \boldsymbol{x} \in \mathbb{F}_{2^k}^n \), for \( n \ge 1 \), into a bit string \( \mathbf{x} \in \{0,1\}^{nk} \).
- \( \mathsf{ToPoly}(\mathbf{a}; d) \): maps a bit-string \( \mathbf{a} \in \{0,1\}^d \), for \( d \ge 1 \), into the polynomial \( \sum_{i=0}^{d-1} \mathbf{a}[i] \cdot x^i \in \mathbb{F}_2[x] \) of degree less than \( d \), using little-endian ordering.
- \( \mathsf{ToBits}(f; d) \): maps a polynomial \( f \in \mathbb{F}_2[x] \) of degree less than \( d \) into its coefficient vector in \( \{0,1\}^d \). This is the inverse of ToPoly; we overload the name ToBits, since under the representation \( \mathbb{F}_{2^k} = \mathbb{F}_2[x]/P_k(x) \) (with \( \alpha_k \) corresponding to \( x \)), the two versions agree on polynomials of degree less than \( k \).
- \( \mathsf{ByteCombine}(\mathbf{x}; \lambda) \): takes a vector of exactly 8 bits, \( \mathbf{x} \in \{0,1\}^8 \), and combines them into a single element in \( \mathbb{F}_{2^\lambda} \) using powers of an \( \mathbb{F}_{2^8} \) generator within \( \mathbb{F}_{2^\lambda} \) and little-endian ordering. (The precise generators we use are specified in Appendix A.1.)

  This ordering, where the most significant bit of the byte indicates the highest power of the \( \alpha_8 \) generator element, matches the interpretation of bytes as polynomials in the AES standard [AES01].

Note that arithmetic on polynomials output by ToPoly is performed in \( \mathbb{F}_2[x] \) without any modular reduction, unless explicitly specified.

In an implementation, depending on the chosen representation of finite field elements, ToField, ToPoly and ToBits may not require any operations (e.g. if field elements are stored as packed byte arrays of polynomial coefficients). We use these functions in this specification document to make explicit when we refer to field elements or to bit strings, and to emphasize either to which finite field the elements belong, or the length of the bit strings.

In Figure 3.5, we describe the bit decomposition algorithm BitDec which decomposes and integer \( i \) into \( d \) bits. The output is in little endian notation, i.e. the bit \( b_0 \) is the parity bit of \( i \). Additionally, Figure 3.5 contains the integer reconstruction algorithm, which maps a bit-string of length \( d \) uniquely into an integer in the interval \( [0..2^d) \). Clearly, \( \mathsf{NumRec}(d, \mathsf{BitDec}(i, d)) = i \) for all \( i \in [0..2^d) \).

<!-- PDF page 17 -->

\(\mathsf{ToField}(\mathbf{x}, k)\)

1: &emsp;**let** \(\alpha_k \in \mathbb{F}_{2^k}\) // The \(\alpha\) element of \(\mathbb{F}_{2^k}\) \
2: &emsp;**if** \(\mathbf{x} \in \{0,1\}^k\) \
3: &emsp;&emsp;**return** \(x := \sum_{i=0}^{k-1} \mathbf{x}[i] \cdot \alpha_k^i\) \
4: &emsp;**else if** \(\mathbf{x} \in \{0,1\}^{nk}\) \
5: &emsp;&emsp;**new** \(\boldsymbol{x} \in \mathbb{F}_{2^k}^n\) \
6: &emsp;&emsp;**for** \(i \in [0..n)\) **do** \
7: &emsp;&emsp;&emsp;\(\boldsymbol{x}[i] := \sum_{j=0}^{k-1} \mathbf{x}[ki+j] \cdot \alpha_k^j\) \
8: &emsp;&emsp;**return** \(\boldsymbol{x}\) \
9: &emsp;**else** \
10: &emsp;&emsp;**return** \(\bot\)

\(\mathsf{ToBits}(\boldsymbol{x}; k, n)\)

1: &emsp;**new** \(\mathbf{x} := \{\} \in \{0,1\}^{nk}\) \
2: &emsp;**for** \(i \in [0..n)\) **do** \
3: &emsp;&emsp;Parse \(x_0 + x_1\alpha_k + \cdots + x_{k-1}\alpha_k^{k-1} = \boldsymbol{x}[i]\) for \(x_j \in \mathbb{F}_2\) \
4: &emsp;&emsp;\(\mathbf{x}_i := x_0 \Vert \cdots \Vert x_{k-1} \in \{0,1\}^k\) \
5: &emsp;&emsp;\(\mathbf{x} := \mathbf{x} \Vert \mathbf{x}_i\) \
6: &emsp;**return** \(\mathbf{x} \in \{0,1\}^{nk}\)

\(\mathsf{ToPoly}(\mathbf{a}; d)\)

1: &emsp;// \(\mathbf{a} \in \{0,1\}^d\), for \(d \ge 1\) \
2: &emsp;**return** \(\sum_{i=0}^{d-1} \mathbf{a}[i] \cdot x^i \in \mathbb{F}_2[x]\)

\(\mathsf{ToBits}(f; d)\)

1: &emsp;// \(f \in \mathbb{F}_2[x]\) with \(\deg f < d\); inverse of \(\mathsf{ToPoly}\) \
2: &emsp;Parse \(f_0 + f_1 x + \cdots + f_{d-1}x^{d-1} = f\) for \(f_j \in \mathbb{F}_2\) \
3: &emsp;**return** \((f_0, \ldots, f_{d-1}) \in \{0,1\}^d\)

\(\mathsf{ByteCombine}(\mathbf{x}; k)\)

1: &emsp;**let** \(\alpha_8 \in \mathbb{F}_{2^k}\) // Generator of \(\mathbb{F}_{2^8}\) within \(\mathbb{F}_{2^k}\) (Appendix A.1) \
2: &emsp;// Viewing \(\mathbf{x}[i] \in \mathbb{F}_2 \subset \mathbb{F}_{2^k}\) \
3: &emsp;**return** \(x = \sum_{i=0}^{7} \mathbf{x}[i] \cdot \alpha_8^i\)

**Fig. 3.4:** Data conversion functions

\(\mathsf{BitDec}(i, d)\)

1: &emsp;**for** \(j \in [0..d)\) \
2: &emsp;&emsp;\(b_j := i \bmod 2\) \
3: &emsp;&emsp;\(i \leftarrow (i - b_j)/2\) \
4: &emsp;**return** \((b_0, \ldots, b_{d-1})\)

\(\mathsf{NumRec}(d, (b_0, \ldots, b_{d-1}))\)

1: &emsp;**return** \(\sum_{j=0}^{d-1} b_j \cdot 2^j\)

**Fig. 3.5:** Bit decomposition and reconstruction algorithms, little endian representation

### 3.3 Cryptographic Primitives

In addition to the one-way functions defined in Section 3.1.1, FAEST uses the following symmetric primitives:

<!-- PDF page 18 -->

- \(\mathsf{PRG} : \{0,1\}^{\lambda} \times \{0,1\}^{128} \times \{0,1\}^{32} \to \{0,1\}^{*}\), a pseudo-random generator taking as input a \(\lambda\)-bit seed, 128-bit initialization vector and 32-bit tweak
- \(\mathsf{H}_0 : \{0,1\}^{128} \to \{0,1\}^{3\lambda}\): hash function generating the BAVC commitment key
- \(\mathsf{H}_1 : \{0,1\}^{*} \to \{0,1\}^{2\lambda}\), collision-resistant hash for vector commitments
- \(\mathsf{H}_2^j : \{0,1\}^{*} \to \{0,1\}^{*}\), for \(j \in \{0,1,2,3\}\), hash function for the \(j\)-th Fiat-Shamir challenge; modeled as a random oracle
- \(\mathsf{H}_3 : \{0,1\}^{*} \to \{0,1\}^{\lambda+128}\), hash function for secret randomness derivation
- \(\mathsf{H}_4 : \{0,1\}^{*} \to \{0,1\}^{128}\), hash function for IV derivation
- \(\mathsf{H}_5 : \{0,1\}^{128} \times \{0,1\}^{32} \times \{0,1\}^{\lambda} \to \{0,1\}^{n}_{\mathsf{mask}}\), domain-separated hash used on the CRT gate labels

*PRG.* The PRG can incorporate both a 128-bit initialization vector \(\mathsf{iv}\), and a 32-bit tweak. These separate different uses of the PRG, increasing concrete security by preventing multi-target attacks (see Section 10.1.2). The \(\mathsf{iv}\) is freshly sampled for each signature, while the tweak is modified for each distinct use within the signing and verification procedures.

We implement \(\mathsf{PRG}\) using AES in CTR mode, as shown in Figure 3.6. The algorithm takes the output bit-length \(m\) as an additional input, and starts by using the secret seed \(\mathsf{sd}\) to create an expanded AES key schedule. The tweak is then incorporated by adding it to the upper 32 bits (in little-endian ordering) of the IV, using \(\mathsf{AddToUpperWord}\). Next, the algorithm runs AES-CTR to obtain \(m\) bits of output, by iteratively encrypting and incrementing the lower 32 bits of the IV modulo \(2^{32}\). Using the lower bits for the counter and the upper bits for the tweak ensures that there is no conflict between these separation mechanisms, and \(\mathsf{PRG}\) is suitable for up to \(2^{32}\) blocks of output and \(2^{32}\) distinct tweaks with the same \(\mathsf{iv}\) input; both of these limits are far above what’s needed in a single run of the signing algorithm.

\(\mathsf{AddToUpperWord}(\mathsf{iv} = (\mathsf{iv}_0, \ldots, \mathsf{iv}_3), \alpha)\)

**Input:** \(\mathsf{iv}_i \in \{0,1\}^{32}\), \(\alpha \in [0..2^{32})\)

**Output:** \(\mathsf{iv}' \in \{0,1\}^{128}\)

1: &emsp;// \(\mathsf{iv}_3\) is “upper” 32 bits in little-endian order \
2: &emsp;\(\mathsf{iv}'_3 \leftarrow \mathsf{NumRec}(32, \mathsf{iv}_3) + \alpha \bmod 2^{32}\) \
3: &emsp;**return** \((\mathsf{iv}_0, \mathsf{iv}_1, \mathsf{iv}_2, \mathsf{BitDec}(\mathsf{iv}'_3, 32))\)

\(\mathsf{AddToLowerWord}(\mathsf{iv}, \alpha)\)

**Input:** \(\mathsf{iv}_i \in \{0,1\}^{32}\), \(\alpha \in [0..2^{32})\)

**Output:** \(\mathsf{iv}' \in \{0,1\}^{128}\)

1: &emsp;// \(\mathsf{iv}_0\) is “lower” 32 bits in little-endian order \
2: &emsp;\(\mathsf{iv}'_0 \leftarrow \mathsf{NumRec}(32, \mathsf{iv}_0) + \alpha \bmod 2^{32}\) \
3: &emsp;**return** \((\mathsf{BitDec}(\mathsf{iv}'_0, 32), \mathsf{iv}_1, \mathsf{iv}_2, \mathsf{iv}_3)\)

\(\mathsf{PRG}(\mathsf{sd}, \mathsf{iv}, \mathsf{twk}; m)\)

**Input:** \(\mathsf{sd} \in \{0,1\}^{\lambda}, \mathsf{iv} \in \{0,1\}^{128}, \mathsf{twk} \in \{0,1\}^{32}, m \in \mathbb{N}\)

**Output:** \(s \in \{0,1\}^m\)

1: &emsp;\(h := \lceil m/128 \rceil\) \
2: &emsp;\(r := m - (h-1) \cdot 128\) \
3: &emsp;\(\overline{\mathbf{k}} \leftarrow \mathsf{AES}\text{-}\lambda.\mathsf{KeyExpansion}(\mathsf{sd})\) \
4: &emsp;\(\mathsf{iv}' \leftarrow \mathsf{AddToUpperWord}(\mathsf{iv}, \mathsf{twk})\) \
5: &emsp;**for** \(i \in [0..h)\) **do** \
6: &emsp;&emsp;\(\mathbf{s}_i \leftarrow \mathsf{AES}\text{-}\lambda.\mathsf{Encrypt}(\mathsf{AddToLowerWord}(\mathsf{iv}', i), \overline{\mathbf{k}})\) \
7: &emsp;**return** \(\mathbf{s}_0 \parallel \cdots \parallel \mathbf{s}_{h-2} \parallel \mathbf{s}_{h-1}[0..r)\)

**Fig. 3.6:** Tweakable PRG based on AES-CTR

<!-- PDF page 19 -->

*Hash functions.* The hash functions are instantiated using SHAKE128, if \(\lambda = 128\), and SHAKE256 otherwise. As with \(\mathsf{PRG}\), for \(\mathsf{H}_2^j\) we write \(\mathsf{H}_2^j(x; \ell)\) to specify the output length \(\ell\) in bits. To ensure domain separation, we append a single byte \(i\) to the message, as follows:

- \(\mathsf{H}_i(m) := \mathrm{SHAKE}(m \Vert i, \ell)\), if \(i \in \{0,1,3,4\}\)
- \(\mathsf{H}_2^j(m) := \mathrm{SHAKE}(m \Vert 8 + j, \ell)\)
- \(\mathsf{H}_5(\mathsf{iv}, e, L) := \mathrm{SHAKE}\big(\mathsf{iv} \Vert \mathsf{BitDec}(e, 32) \Vert L \Vert 5, n_{\mathsf{mask}}\big)\)

Here, SHAKE is either SHAKE128 or SHAKE256, depending on \(\lambda\).

In our security proofs, we model \(\mathsf{H}_0, \mathsf{H}_1, \mathsf{H}_2^j, \mathsf{H}_4, \mathsf{H}_5\) as random oracles, while \(\mathsf{H}_3\) is modeled as a pseudo-random function where the last \(\lambda\) input bits are the key (for the case of deterministic signing, \(\mathsf{H}_3\) is instead modeled as a random oracle).

## 4 Additional Building Blocks

In this section we present two important components of our scheme, namely AES and the universal hash functions used in the consistency checks described in Section 2.

### 4.1 AES and Rijndael

The Advanced Encryption Standard (AES) algorithm is a symmetric-key cipher with a 128-bit block size and key length of 128, 192 or 256 bits, running in \(R = 10\), 12 or 14 rounds (depending on the key length) [AES01]. These three versions of the AES algorithm will be denoted AES128, AES192 and AES256 respectively. The AES algorithm is a standardised variant of the Rijndael algorithm [DR02] which also accepts plaintext blocks of length 192 and 256 bits.

Each execution of the AES algorithm uses three routines: key expansion (which generates round keys), encryption (called “cipher” in the standard) and decryption (or inverse cipher). The Rijndael algorithm uses the same routines, with different size parameters. In this document, we will ignore the decryption routine as we will use encryption (including key expansion) as a one-way function (OWF). To describe these routines we will use the following terms.

**(Cipher) Key.** Secret, cryptographic key that is used by the key expansion routine to generate the round keys (also called expanded key); it can be pictured as a rectangular array of bytes, having four rows and \(N_{\mathsf{k}}\) columns. Both AES and Rijndael accept \(N_{\mathsf{k}} \in \{4,6,8\}\).

**Round key.** Round keys are values derived from the key using the key expansion routine; they are applied to the state in the encryption routine.

**State.** Intermediate Cipher result that can be pictured as a rectangular array of bytes, having four rows and \(N_{\mathsf{st}}\) columns. In the case of AES \(N_{\mathsf{st}} = 4\) is fixed by the standard. The Rijndael algorithm also accepts states with \(N_{\mathsf{st}} \in \{6,8\}\).

**S-box.** Non-linear substitution table used to perform one-to-one byte substitutions.

The Rijndael algorithm sometimes runs more rounds in the encryption routine than AES does for the same \(N_{\mathsf{k}}\), depending on the block size \(N_{\mathsf{st}}\). The following table gives the different values of \(R\); it can be summarised as \(R := \max(N_{\mathsf{k}}, N_{\mathsf{st}}) + 6\).

| \(R\) | \(N_{\mathsf{st}} = 4\) | \(N_{\mathsf{st}} = 6\) | \(N_{\mathsf{st}} = 8\) |
| --- | --- | --- | --- |
| \(N_{\mathsf{k}} = 4\) | 10 | 12 | 14 |
| \(N_{\mathsf{k}} = 6\) | 12 | 12 | 14 |
| \(N_{\mathsf{k}} = 8\) | 14 | 14 | 14 |

<!-- PDF page 20 -->

*The State.* As mentioned above, the intermediary result of the AES encryption, on which the next round of operations is about to be performed, can be arranged in a \(4 \times N_{\mathsf{st}}\) rectangular array of bytes called the state. In this section, we denote this state array by \(s\), and refer to each byte of \(s\) as \(s_{r,c}\), where \(0 \le r < 4\) and \(0 \le c < N_{\mathsf{st}}\) denote respectively the row and column indices of the byte.

We note that we follow the approach of the standard and view the state as an array of columns when appropriate. That is, to interpret the \(4 \times N_{\mathsf{st}}\) array as a \(4 \cdot N_{\mathsf{st}}\)-byte string, we read the rectangular array by first going down the first column, and then moving on to the second (i.e. in column-major order):

\[
s \to s_{0,0}s_{1,0}s_{2,0}s_{3,0}s_{0,1} \ldots s_{1,N_{\mathsf{st}}-1}s_{2,N_{\mathsf{st}}-1}s_{3,N_{\mathsf{st}}-1}.
\]

**4.1.1 The AES S-box.** The only non-linear component of the AES and Rijndael algorithms is the S-box byte-for-byte substitution; the \(\mathsf{SubBytes}\) transformation is then obtained by applying the S-box substitution independently to each byte of the state. The S-box itself is composed of two transformations:

1. Taking the multiplicative inverse in the finite field \(GF(2^8)\), and mapping 0 to itself.
2. Applying the following \(GF(2)\)-affine transformation:

\[
b_i \mapsto b_i \oplus b_{(i+4) \bmod 8} \oplus b_{(i+5) \bmod 8} \oplus b_{(i+6) \bmod 8} \oplus b_{(i+7) \bmod 8} \oplus c_i,
\]

for \(0 \le i < 8\), where \(b_i\) is the \(i\)-th bit of the byte, and \(c_i\) is the \(i\)-th bit of a byte \(c\) with value `0110 0011`. We denote this transformation on the byte \(b\) as \(b' = L(b)\) but stress that it is only affine over \(GF(2)\).

**4.1.2 The AES and Rijndael Algorithms.** In addition to \(\mathsf{SubBytes}\), there are three other operations defined by the AES standard: \(\mathsf{ShiftRows}\), \(\mathsf{MixColumns}\) and \(\mathsf{AddRoundKey}\). These same operations are similarly defined for the Rijndael algorithm [DR02]. These are used as part of two routines, \(\mathsf{KeyExpansion}\) and \(\mathsf{Encrypt}\), which respectively expand the \(\lambda\)-bit key \(\mathbf{k}\) into \(R+1\) round keys and transform the input array (plaintext block) into the output array (ciphertext block).

\(\mathsf{ShiftRows}_{N_{\mathsf{st}}}\). In this first transformation, the bytes in the rows of the State are cyclically shifted left by different increments. For the AES algorithm with \(N_{\mathsf{st}} = 4\), the first row is not changed, the second row shifts by one, the third row shifts by two, and the last row shifts by three. This effects the following permutation on the state:

\[
\begin{array}{cccc}
\hline
s_{0,0} & s_{0,1} & s_{0,2} & s_{0,3} \\ \hline
s_{1,0} & s_{1,1} & s_{1,2} & s_{1,3} \\ \hline
s_{2,0} & s_{2,1} & s_{2,2} & s_{2,3} \\ \hline
s_{3,0} & s_{3,1} & s_{3,2} & s_{3,3} \\ \hline
\end{array}
\longrightarrow
\begin{array}{cccc}
\hline
s_{0,0} & s_{0,1} & s_{0,2} & s_{0,3} \\ \hline
s_{1,1} & s_{1,2} & s_{1,3} & s_{1,0} \\ \hline
s_{2,2} & s_{2,3} & s_{2,0} & s_{2,1} \\ \hline
s_{3,3} & s_{3,0} & s_{3,1} & s_{3,2} \\ \hline
\end{array}
\]

For the Rijndael algorithm, these shifts are the same when \(N_{\mathsf{st}} = 6\), but differ for \(N_{\mathsf{st}} = 8\). In this second case, the third row is shifted by three (instead of two) and the fourth row is shifted by four (instead of three).

\(\mathsf{MixColumns}\). This second transformation applies a \(\mathbb{F}_{2^8}\)-linear transformation to each of the columns of the state, identically and independently. Since each column of the state containes exactly four bytes in both AES and Rijndael, this transformation is identical for both algorithms.

<!-- PDF page 21 -->

While the standard presents this transformation first using polynomial multiplication in \(GF(2^8)[x]\) followed by reduction modulo \(x^4 + 1\), we present it here directly as a matrix multiplication:

\[
\begin{bmatrix} s'_{0,c} \\ s'_{1,c} \\ s'_{2,c} \\ s'_{3,c} \end{bmatrix}
=
\begin{bmatrix}
\{\mathtt{02}\} & \{\mathtt{03}\} & \{\mathtt{01}\} & \{\mathtt{01}\} \\
\{\mathtt{01}\} & \{\mathtt{02}\} & \{\mathtt{03}\} & \{\mathtt{01}\} \\
\{\mathtt{01}\} & \{\mathtt{01}\} & \{\mathtt{02}\} & \{\mathtt{03}\} \\
\{\mathtt{03}\} & \{\mathtt{01}\} & \{\mathtt{01}\} & \{\mathtt{02}\}
\end{bmatrix}
\begin{bmatrix} s_{0,c} \\ s_{1,c} \\ s_{2,c} \\ s_{3,c} \end{bmatrix}
\qquad \text{for } 0 \le c < N_{\mathsf{st}}.
\]

Here, the bytes of the state are viewed as \(\mathbb{F}_{2^8}\) elements according to the \(\mathsf{ByteCombine}\) routine and the matrix coefficients are taken from the following values:

| Byte | Field element |
| --- | --- |
| \(\{\mathtt{01}\}\) | \(1\) |
| \(\{\mathtt{02}\}\) | \(\alpha\) |
| \(\{\mathtt{03}\}\) | \(\alpha + 1\) |

where \(\alpha\) generates \(\mathbb{F}_{2^8}\).

\(\mathsf{AddRoundKey}\). This final transformation adds one of the round keys to the state with a simple bit-wise XOR operation. Each round key is made up of \(N_{\mathsf{st}}\) words of 4 bytes each, derived from the key expansion routine, which are each added onto the state such that

\[
\begin{bmatrix} s'_{0,c} \\ s'_{1,c} \\ s'_{2,c} \\ s'_{3,c} \end{bmatrix}
=
\begin{bmatrix} s_{0,c} \\ s_{1,c} \\ s_{2,c} \\ s_{3,c} \end{bmatrix}
\oplus
\begin{bmatrix}
\bar{\mathbf{k}}[\mathtt{round} * N_{\mathsf{st}} + c]_0 \\
\bar{\mathbf{k}}[\mathtt{round} * N_{\mathsf{st}} + c]_1 \\
\bar{\mathbf{k}}[\mathtt{round} * N_{\mathsf{st}} + c]_2 \\
\bar{\mathbf{k}}[\mathtt{round} * N_{\mathsf{st}} + c]_3
\end{bmatrix}
\qquad \text{for } 0 \le c < N_{\mathsf{st}},
\]

where the \(\bar{\mathbf{k}}[i]\) are the expanded key words, and \(0 \le \mathtt{round} \le R\) indicates the current round of the algorithm.

*Key Expansion routine.* Before starting the \(R\) rounds of the encryption routine, the AES and Rijndael algorithms perform the key expansion routine on the cipher key \(\mathbf{k}\) to obtain a total of \(N_{\mathsf{st}} \cdot (R+1)\) expanded key words. To do so, the key expansion routine makes use of two transformations:

\(\mathsf{SubWord}\) Takes a 4-byte input word and returns an output word by applying the AES S-box to each of the four bytes.

\(\mathsf{RotWord}\) Takes a 4-byte input word \([a_0, a_1, a_2, a_3]\) and performs a cyclic permutation to return the 4-byte output word \([a_1, a_2, a_3, a_0]\).

In addition, a round constant with value \([\mathtt{Rcon}[\mathtt{i}] \Vert \{\mathtt{00}\} \Vert \{\mathtt{00}\} \Vert \{\mathtt{00}\}]\) is added at certain intervals during the key expansion (after every multiple of \(N_{\mathsf{k}}\) words); the value \(\mathtt{Rcon}[\mathtt{i}]\) is computed as \(\{\mathtt{02}\}^i = \alpha_8^i \in \mathbb{F}_{2^8}\). The different values of \(\mathtt{Rcon}[\mathtt{i}]\) are for the AES algorithm with \(N_{\mathsf{st}} = 4\) are listed in Table 4.1; the values of \(\mathtt{Rcon}[\mathtt{i}]\) for greater values of \(i\) for the Rijndael algorithm can be derived by continuing the sequence.

The \(\mathsf{KeyExpansion}\) routine (Fig. 4.2) first places the \(N_{\mathsf{k}}\) words of the key \(\mathbf{k}\) into the first \(N_{\mathsf{k}}\) words of the expanded key \(\bar{\mathbf{k}}\), and then computes each next word \(\bar{\mathbf{k}}[i]\) as the XOR of the one before, \(\bar{\mathbf{k}}[i{-}1]\), with the one \(N_{\mathsf{k}}\) words back, \(\bar{\mathbf{k}}[i{-}N_{\mathsf{k}}]\). Every \(N_{\mathsf{k}}\) words, a transformation to \(\bar{\mathbf{k}}[i-1]\) is applied before the XOR: first with \(\mathsf{RotWord}\), then with \(\mathsf{SubWord}\), and finally with an XOR with the round constant word \([\mathtt{Rcon}[\mathtt{i}/\mathtt{N}_{\mathsf{k}} - \mathtt{1}] \Vert \{\mathtt{00}\} \Vert \{\mathtt{00}\} \Vert \{\mathtt{00}\}]\). When \(\lambda = 256\), for which \(N_{\mathsf{k}} = 8\), there is an additional \(\mathsf{SubWord}\) operation applied to \(\bar{\mathbf{k}}[i-1]\) when the word index \(i \bmod 8 = 4\), but without the \(\mathsf{RotWord}\) transformation or the XOR with the round constant word.

<!-- PDF page 22 -->

| Round index \(\mathtt{i}\) | 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| \(\mathtt{Rcon}[\mathtt{i}]\) | \(\{\mathtt{01}\}\) | \(\{\mathtt{02}\}\) | \(\{\mathtt{04}\}\) | \(\{\mathtt{08}\}\) | \(\{\mathtt{10}\}\) | \(\{\mathtt{20}\}\) | \(\{\mathtt{40}\}\) | \(\{\mathtt{80}\}\) | \(\{\mathtt{1b}\}\) | \(\{\mathtt{36}\}\) |

**Table 4.1:** Round constant values for the AES algorithm, in bytes.

\(\mathsf{KeyExpansion}(\mathbf{k}; \mathtt{param}_{\mathsf{OWF}})\)

1: &emsp;**new** \(\bar{\mathbf{k}} \in [\{0,1\}^{32}; N_{\mathsf{st}}(R+1)]\) // Empty expanded key, as an array of words \
2: &emsp;**for** \(i \in [0..N_{\mathsf{k}})\) **do** \
3: &emsp;&emsp;\(\bar{\mathbf{k}}[i] := \mathbf{k}[i]\) // Here \(\mathbf{k} \in [\{0,1\}^{32}; N_{\mathsf{k}}]\) is viewed as an array of words \
4: &emsp;**for** \(i \in [N_{\mathsf{k}}..N_{\mathsf{st}}(R+1))\) **do** \
5: &emsp;&emsp;\(\mathbf{tmp} := \bar{\mathbf{k}}[i-1]\) \
6: &emsp;&emsp;**if** \(i \bmod N_{\mathsf{k}} = 0\) **then** \
7: &emsp;&emsp;&emsp;\(\mathbf{tmp} := \mathsf{SubWord}(\mathsf{RotWord}(\mathbf{tmp})) + [\mathtt{Rcon}[i/N_{\mathsf{k}} - \mathtt{1}] \Vert \{\mathtt{00}\} \Vert \{\mathtt{00}\} \Vert \{\mathtt{00}\}]\) \
8: &emsp;&emsp;**if** \(N_{\mathsf{k}} > 6\) **and** \(i \bmod N_{\mathsf{k}} = 4\) **then** \
9: &emsp;&emsp;&emsp;\(\mathbf{tmp} := \mathsf{SubWord}(\mathbf{tmp})\) \
10: &emsp;&emsp;\(\bar{\mathbf{k}}[i] := \bar{\mathbf{k}}[i - N_{\mathsf{k}}] + \mathbf{tmp}\) \
11: &emsp;**return** \(\bar{\mathbf{k}}\)

**Fig. 4.2:** The AES and Rijndael key expansion routines

*Encryption routine.* The \(\mathsf{Encrypt}\) routine (Fig. 4.3) matches that given by the AES standard [AES01, Figure 5] and the original Rijndael specification. First, the input plaintext \(\mathbf{in} \in \{0,1\}^{32 \cdot N_{\mathsf{st}}}\) is bit-wise XOR-ed with the first \(N_{\mathsf{st}}\) words of the expanded key at line 3. Second, for all but the last round, the \(\mathsf{SubBytes}\), \(\mathsf{ShiftRows}\) and \(\mathsf{MixColumns}\) transformations are applied in sequence to the state, before a new XOR with the next \(N_{\mathsf{st}}\) words of the expanded key (lines 5–9). Finally, the last round applies the same transformations with the exception of \(\mathsf{MixColumns}\). All of this leaves the state containing the ciphertext array \(\mathbf{out} \in \{0,1\}^{32 \cdot N_{\mathsf{st}}}\).

### 4.2 Universal Hashing

Two of the consistency checks used in FAEST require a family of linear, universal hash functions. In order to get tight bounds and fast algorithms, we use a combination of small matrix hashes and polynomial hashes, which are designed to take advantage of CPUs with 64-bit binary polynomial multipliers, whilst supporting security parameters \(\lambda \in \{128, 192, 256\}\).

The hash functions are specified in Figure 4.4, and analyzed in the remainder of this section. We need the hashes to be \(\varepsilon\)-almost universal, as defined below. For some intermediate building blocks, we will also use the \(\varepsilon\)-almost uniform property.

**Definition 4.1.** A family of linear hash functions is a family of matrices \(\mathcal{H} \subseteq \mathbb{F}_q^{r \times n}\). The family is \(\varepsilon\)-almost universal if for any non-zero \(\mathbf{x} \in \mathbb{F}_q^n\),

\[
\Pr_{\mathbf{H} \leftarrow \mathcal{H}} [\mathbf{H}\mathbf{x} = 0] \le \varepsilon.
\]

The family is \(\varepsilon\)-almost uniform, if for any non-zero \(\mathbf{x} \in \mathbb{F}_q^n\) and for any \(\mathbf{v} \in \mathbb{F}_q^r\),

\[
\Pr_{\mathbf{H} \leftarrow \mathcal{H}} [\mathbf{H}\mathbf{x} = \mathbf{v}] \le \varepsilon.
\]

<!-- PDF page 23 -->

\(\mathsf{Encrypt}(\mathbf{in}, \bar{\mathbf{k}}; \mathtt{param}_{\mathsf{OWF}})\)

1: &emsp;**new** \(\mathtt{state} \in \{0,1\}^{32 \cdot N_{\mathsf{st}}}\) \
2: &emsp;\(\mathtt{state} := \mathbf{in}\) \
3: &emsp;\(\mathsf{AddRoundKey}(\mathtt{state}, \bar{\mathbf{k}}[0..N_{\mathsf{st}} - 1])\) \
4: &emsp;**for** \(r \in [1..R)\) **do** \
5: &emsp;&emsp;\(\mathsf{SubBytes}(\mathtt{state})\) \
6: &emsp;&emsp;\(\mathsf{ShiftRows}_{N_{\mathsf{st}}}(\mathtt{state})\) \
7: &emsp;&emsp;\(\mathsf{MixColumns}(\mathtt{state})\) \
8: &emsp;&emsp;\(\mathsf{AddRoundKey}(\mathtt{state}, \bar{\mathbf{k}}[N_{\mathsf{st}}r..N_{\mathsf{st}}(r+1) - 1])\) \
9: &emsp;\(\mathsf{SubBytes}(\mathtt{state})\) \
10: &emsp;\(\mathsf{ShiftRows}_{N_{\mathsf{st}}}(\mathtt{state})\) \
11: &emsp;\(\mathsf{AddRoundKey}(\mathtt{state}, \bar{\mathbf{k}}[N_{\mathsf{st}}R..N_{\mathsf{st}}(R+1) - 1])\) \
12: &emsp;**return** \(\mathbf{out} := \mathtt{state}\)

**Fig. 4.3:** The encryption routine

Note that the algorithms in Figure 4.4 specify how a random bit string \(\mathsf{sd}\) of the appropriate length is used to sample a function from the family and evaluate it on a given input \(\mathbf{x}\).

Our hashes must also satisfy the following hiding property.

**Definition 4.2.** A matrix \(\mathbf{H} \in \mathbb{F}_q^{r \times (n+h)}\) is \(\mathbb{F}_q^n\)-hiding if the distribution of \(\mathbf{H}\mathbf{v}\) is independent from \(\mathbf{v}_{[0..n)}\) when \(\mathbf{v}_{[n..n+h)} \leftarrow \mathbb{F}_q^h\). A hash family \(\mathcal{H} \subseteq \mathbb{F}_q^{r \times (n+h)}\) is \(\mathbb{F}_q^n\)-hiding if every \(\mathbf{H} \in \mathcal{H}\) is \(\mathbb{F}_q^n\)-hiding.

We will use the following, straightforward method of transforming a uniform hash family into a universal family that is hiding.

**Proposition 4.3.** Let \(\mathcal{H} \subseteq \mathbb{F}_q^{r \times n}\) be an \(\varepsilon\)-almost uniform hash family. Let \(\mathcal{H}' \subseteq \mathbb{F}_q^{r \times (n+r)}\) be the family \(\{[\mathbf{H} \ I_r] : \mathbf{H} \in \mathcal{H}\}\), where \(I_r\) is the \(r \times r\) identity matrix. Then, it holds that (1) \(\mathcal{H}'\) is \(\varepsilon\)-almost universal, and (2) \(\mathcal{H}'\) is \(\mathbb{F}_q^n\)-hiding.

*Proof.* Let \(\mathbf{x} = \begin{bmatrix} \mathbf{x}_0 \\ \mathbf{x}_1 \end{bmatrix}\) be non-zero, for \(\mathbf{x}_0 \in \mathbb{F}_q^n\) and \(\mathbf{x}_1 \in \mathbb{F}_q^r\). If \(\mathbf{H}' \leftarrow \mathcal{H}'\) then, \(\mathbf{H}'\mathbf{x} = 0\) implies \(\mathbf{H}\mathbf{x}_0 = -\mathbf{x}_1\). If \(\mathbf{x}_0 = 0\), then \(\mathbf{x}_1 \neq 0\) and hence \(\mathbf{H}'\mathbf{x} = \mathbf{x}_1 \neq 0\), a contradiction. Therefore \(\mathbf{x}_0 \neq 0\), so this holds with probability at most \(\varepsilon\). For the second part, the hiding property holds because \(I_r\) ensures that if the last \(r\) elements of the input to the hash are uniform then they perfectly mask the rest. \(\square\)

**4.2.1 Standard Constructions.** As building blocks, we use two well-known constructions of linear universal hash families [CW79, BJKS94]. The first is a simple matrix hash family, where \(\mathcal{H} = \mathbb{F}_q^{r \times n}\), which is \(q^{-r}\)-uniform. The second is a polynomial-based hash, where the input \(\mathbf{v} \in \mathbb{F}_q^n\) is parsed as the coefficients of a polynomial of degree up to \(n-1\), and sampling a hash function involves evaluating the polynomial at a randomly chosen point in \(\mathbb{F}_q\). Since the polynomial has at most \(n-1\) roots over \(\mathbb{F}_q\), this hash family is \((n-1)/q\)-almost universal. We also use a variant of this where the random point is restricted to a subset \(S \subset \mathbb{F}_q\), which is \((n-1)/\lvert S \rvert\)-universal.

<!-- PDF page 24 -->

\(\mathsf{VOLEHash}(\mathsf{sd}, (\boldsymbol{x}_0, \boldsymbol{x}_1) \in \mathbb{F}_{2^\lambda}^{\ell + d_{\mathsf{zk}} - 1} \times \mathbb{F}_{2^\lambda}^4)\)

1: &emsp;\(\ell' := \ell + d_{\mathsf{zk}} - 1\) \
2: &emsp;// \(\lambda\)-bit \(\mathbf{r}_i, \mathbf{s}_i\); 64-bit \(\mathbf{t}\) \
3: &emsp;Parse \(\mathsf{sd} = (\mathbf{r}_0 \Vert \mathbf{r}_1 \Vert \mathbf{r}_2 \Vert \mathbf{r}_3 \Vert \mathbf{s}_0 \Vert \mathbf{s}_1 \Vert \mathbf{s}_2 \Vert \mathbf{s}_3 \Vert \mathbf{t}) \in \{0,1\}^{8\lambda+64}\) \
4: &emsp;\(r_i := \mathsf{ToField}(\mathbf{r}_i, \lambda)\), **for** \(i \in [0..4)\) \
5: &emsp;\(s_i := \mathsf{ToField}(\mathbf{s}_i, \lambda)\),**for** \(i \in [0..4)\) \
6: &emsp;\(s_4 := \mathsf{ToField}(\mathbf{t} \Vert 0^{\lambda-64}, \lambda)\) \
7: &emsp;\(y_j := \sum_{i=0}^{\ell'-1} s_j^{\ell'-1-i} \boldsymbol{x}_0[i] \in \mathbb{F}_{2^\lambda}\), **for** \(j \in [0..5)\) \
8: &emsp;\(h_j := r_j y_0 + y_{j+1} + \boldsymbol{x}_1[j]\), **for** \(j \in [0..4)\) \
9: &emsp;\(\mathbf{h} := (h_0, h_1, h_2, h_3) \in \mathbb{F}_{2^\lambda}^4\) \
10: &emsp;**return** \(\mathbf{h}\)

\(\mathsf{ZKHash}(\mathsf{sd}, (\boldsymbol{x}_0, x_1) \in \mathbb{F}_{2^\lambda}^{C} \times \mathbb{F}_{2^\lambda})\)

1: &emsp;// \(\lambda\)-bit \(\mathbf{r}_i, \mathbf{s}\); 64-bit \(\mathbf{t}\) \
2: &emsp;Parse \(\mathsf{sd} = (\mathbf{r}_0 \Vert \mathbf{r}_1 \Vert \mathbf{s} \Vert \mathbf{t}) \in \{0,1\}^{3\lambda+64}\) \
3: &emsp;\(r_i := \mathsf{ToField}(\mathbf{r}_i, \lambda)\), **for** \(i \in \{0,1\}\) \
4: &emsp;\(s := \mathsf{ToField}(\mathbf{s}, \lambda)\) \
5: &emsp;\(t := \mathsf{ToField}(\mathbf{t} \Vert 0^{\lambda-64}, \lambda)\) \
6: &emsp;\(h_0 := \sum_{i=0}^{C-1} s^{C-1-i} \cdot \boldsymbol{x}_0[i]\) \
7: &emsp;\(h_1 := \sum_{i=0}^{C-1} t^{C-1-i} \cdot \boldsymbol{x}_0[i]\) \
8: &emsp;\(\mathbf{h} := r_0 \cdot h_0 + r_1 \cdot h_1 + x_1 \in \mathbb{F}_{2^\lambda}\) \
9: &emsp;**return** \(\mathbf{h}\)

**Fig. 4.4:** Universal hashing algorithms

**4.2.2 Composition and Truncation of Hashes.** We rely on the following composition results. Similar properties have been shown in e.g. [Sti92, Roy22].

**Proposition 4.4.** Let \(\mathcal{H}, \mathcal{H}'\) be \(\varepsilon\) and \(\varepsilon'\)-almost universal families. Then, the concatenation \(\{\begin{bmatrix} \mathbf{H} \\ \mathbf{H}' \end{bmatrix} : \mathbf{H} \in \mathcal{H}, \mathbf{H}' \in \mathcal{H}'\}\) is \(\varepsilon\varepsilon'\)-almost universal.

*Proof.* Follows from independence of \(\mathbf{H}\) and \(\mathbf{H}'\). \(\square\)

**Proposition 4.5.** Let \(\mathcal{H} \subseteq \mathbb{F}_q^{r' \times n}\) be \(\varepsilon\)-almost universal and \(\mathcal{H}' \subseteq \mathbb{F}_q^{r \times r'}\) be \(\varepsilon'\)-almost uniform. Then, the product \(\{\mathbf{H}'\mathbf{H} : \mathbf{H} \in \mathcal{H}, \mathbf{H}' \in \mathcal{H}'\}\) is \((\varepsilon + \varepsilon')\)-almost uniform.

*Proof.* Let \(\mathbf{x} \in \mathbb{F}_q^n\) be non-zero. Then, \(\mathbf{x}' = \mathbf{H}\mathbf{x}\) is non-zero with probability at least \(1 - \varepsilon\). If \(\mathbf{x}'\) is non-zero, then for any \(\mathbf{v} \in \mathbb{F}_q^r\), \(\mathbf{H}'\mathbf{x}' \neq \mathbf{v}\) with probability at least \(1 - \varepsilon'\), by the uniformity of \(\mathcal{H}'\). It follows that \(\Pr[\mathbf{H}'\mathbf{H}\mathbf{x} \neq \mathbf{v}] \ge (1 - \varepsilon)(1 - \varepsilon') \ge 1 - \varepsilon - \varepsilon'\), and so the product is an \((\varepsilon + \varepsilon')\)-almost uniform family. \(\square\)

**4.2.3 VOLE Universal Hash.** For the CRT mask generation, \(\mathsf{VOLEHash}\) runs on \(\ell + d_{\mathsf{zk}} - 1 + 4\) elements of \(\mathbb{F}_{2^\lambda}\), and outputs \(4\lambda\) bits to match what’s needed for the analysis of the KOS check. The algorithm runs several polynomial-based hashes and then combines them with a random matrix hash.

To achieve \(4\lambda\) bits of security, we use 4 polynomial hashes with full-length challenges in \(\mathbb{F}_{2^\lambda}\), plus one with a shorter 64-bit challenge. This means that we consider the input vector \(\mathbf{x}_0 \in \mathbb{F}_{2^\lambda}^{\ell'}\) as coefficients of a polynomial, which we evaluate in the randomly chosen points \(s_0, \ldots, s_4\) by computing the inner product of \(\mathbf{x}_0\) with \((s_j^{\ell'-1}, \ldots, s_j, 1)\) for \(j \in [0, 5)\). These give the five intermediate hash outputs \(y_0, \ldots, y_4 \in \mathbb{F}_{2^\lambda}\), which we then map to four elements via

\[
\begin{bmatrix} h_0 \\ h_1 \\ h_2 \\ h_3 \end{bmatrix}
=
\begin{bmatrix}
r_0 & 1 & 0 & 0 & 0 \\
r_1 & 0 & 1 & 0 & 0 \\
r_2 & 0 & 0 & 1 & 0 \\
r_3 & 0 & 0 & 0 & 1
\end{bmatrix}
\begin{bmatrix} y_0 \\ y_1 \\ y_2 \\ y_3 \\ y_4 \end{bmatrix} .
\]

where \(r_0, r_1, r_2, r_3 \in \mathbb{F}_{2^\lambda}\) are additional random seed elements. The hiding property is achieved by adding the last four input elements \(\boldsymbol{x}_1\) to \((h_0, h_1, h_2, h_3)\).

**Lemma 4.6.** Write \(\ell' = \ell + d_{\mathsf{zk}} - 1\). \(\mathsf{VOLEHash}\) is an \(\varepsilon_{\mathsf{v}}\)-almost universal hash family in \(\mathbb{F}_{2^\lambda}^{4 \times (\ell'+4)}\), for \(\varepsilon_{\mathsf{v}} = 2^{-4\lambda}(1 + 2^{-4})\), if \(\ell' \le 2^{12}\). Furthermore, \(\mathsf{VOLEHash}\) is \(\mathbb{F}_{2^\lambda}^{\ell'}\)-hiding.

<!-- PDF page 25 -->

By Proposition 4.3 it suffices to show \( \varepsilon_{\mathsf{v}} \)-uniformity of \( (h_0, h_1, h_2, h_3) \) without adding \( \boldsymbol{x}_1 \). Note that this cannot be argued by composing Proposition 4.5 with a matrix hash, since the outer matrix hash is not uniform for all non-zero inputs (which is clearly seen if e.g. \( y_0 = 0, y_1 \ne 0 \)).

*Proof.* Let \( P(X) := \sum_{i=0}^{\ell'-1} \boldsymbol{x}_0[i] \cdot X^{\ell'-1-i} \) be the degree-\( < \ell' \) polynomial defined by an input \( \boldsymbol{x}_0 \), so \( y_j = P(s_j) \) for each \( j \in [0..5) \). Since \( \boldsymbol{x}_0 \ne 0 \), \( P(X) \) is not the zero polynomial. Fix an arbitrary target \( (v_0, v_1, v_2, v_3) \in \mathbb{F}_{2^\lambda}^4 \), and consider two cases depending on whether \( y_0 = P(s_0) \) is zero. If \( y_0 \ne 0 \), each equation \( r_i y_0 + y_{i+1} = v_i \) has exactly one solution in \( r_i \), regardless of the value of \( y_{i+1} \). Since \( r_0, r_1, r_2, r_3 \) are uniform and independent of \( s_0, \ldots, s_4 \), conditioned on \( y_0 \ne 0 \) the target is hit with probability exactly \( 2^{-4\lambda} \). Now suppose \( y_0 = 0 \). Since \( P \ne 0 \) has at most \( \deg P \le \ell' - 1 \) roots, this event occurs with probability at most \( (\ell' - 1)/2^\lambda \) over \( s_0 \), and furthermore it forces \( \deg P \ge 1 \), since a nonzero constant polynomial has no roots. The output when \( y_0 = 0 \) is then exactly \( (y_1, y_2, y_3, y_4) \). For any fixed \( v \in \mathbb{F}_{2^\lambda} \), \( P(X) - v \) is a nonzero polynomial of degree \( \le \ell' - 1 \), so \( y_1 = P(s_1), y_2 = P(s_2), y_3 = P(s_3) \) each hit their target with probability at most \( (\ell' - 1)/2^\lambda \), while \( y_4 = P(s_4) \), with 64-bit \( s_4 \), does so with probability at most \( (\ell' - 1)/2^{64} \). This gives \( \Pr[(y_1, y_2, y_3, y_4) = (v_0, v_1, v_2, v_3) \mid y_0 = 0] \le (\ell' - 1)^4/2^{3\lambda+64} \). Combining both cases, \( \Pr[(h_0, h_1, h_2, h_3) = (v_0, v_1, v_2, v_3)] \le 2^{-4\lambda} + (\ell' - 1)^5/2^{4\lambda+64} \le 2^{-4\lambda}(1 + 2^{-4}) \), for all \( \ell' \le 2^{12} \). \(\square\)

**4.2.4 ZK Universal Hash.** Our second hash, used for verifying AES constraints in ZK, must be linear over \( \mathbb{F}_{2^\lambda} \). It works on inputs of \( C' = C + 1 \) field elements, where \( C \) is the number of constraints. We map the seed \( \mathsf{sd} \) into \( r_0, r_1, s, t \in \mathbb{F}_{2^\lambda} \), where \( r_0, r_1 \) and \( s \) are uniform, while \( t \) (viewed as an \( \mathbb{F}_2 \) polynomial) is zero in all its degree \( \ge 64 \) coefficients (and uniform otherwise). Let

\[
\mathbf{r}^\top := \begin{bmatrix} r_0 \; r_1 \end{bmatrix} \begin{bmatrix} s^{C-1} \; s^{C-2} \cdots s \; 1 \\ t^{C-1} \; t^{C-2} \cdots t \; 1 \end{bmatrix}
\]

The hash of an input \( \boldsymbol{x} = (\boldsymbol{x}_0, x_1) \in \mathbb{F}_{2^\lambda}^C \times \mathbb{F}_{2^\lambda} \) is simply \( h = \mathbf{r}^\top \boldsymbol{x}_0 + x_1 \).

**Lemma 4.7.** ZKHash is an \( \varepsilon_{\mathsf{zk}} \)-almost universal hash family in \( \mathbb{F}_{2^\lambda}^{1 \times C'} \), for \( \varepsilon_{\mathsf{zk}} = 2^{-\lambda}(1 + 2^{-38}) \), if \( C' \le 2^{13} \). Furthermore, ZKHash is \( \mathbb{F}_{2^\lambda}^C \)-hiding.

As with VOLEHash, by Proposition 4.3 it suffices to show \( \varepsilon_{\mathsf{zk}} \)-uniformity of the hash defined by \( \mathbf{r}^\top \mathbf{x}_0 \).

*Proof.* This hash is a product of two separate hashes. The outer hash — multiplication by \( (r_0 \; r_1) \) — is a standard matrix hash, which is \( 2^{-\lambda} \)-almost uniform. The inner hash is a concatenation of two polynomial evaluations, the first of which defines an almost-universal hash for \( \varepsilon_0 = (C' - 1)/2^\lambda \), and the second for \( \varepsilon_1 = (C' - 1)/2^{64} \); together, this gives an \( \varepsilon_0 \varepsilon_1 \)-almost universal hash (via Proposition 4.4), where \( \varepsilon_0 \varepsilon_1 \le (C')^2/2^{\lambda+64} \le 2^{-\lambda-38} \), for all \( C' \le 2^{13} \). Combining the inner and outer parts, from Proposition 4.5 we get that ZKHash is \( \varepsilon_{\mathsf{zk}} \)-almost uniform for \( \varepsilon_{\mathsf{zk}} = 2^{-\lambda}(1 + 2^{-38}) \). \(\square\)

<!-- PDF page 26 -->

## 5 VOLE-in-the-Head Functions

In this section we define the batch all-but-one vector commitment scheme used by FAEST and the conversion of its leaf seeds into the \( \tau \) small VOLE instances. The BAVC construction is specified in Section 5.2, and ConvertToVOLE is specified in Section 5.4. The challenge-decomposition procedures \( \mathsf{DecodeChall}_{\mathsf{3}} \) and \( \mathsf{DecodeAllChall}_{\mathsf{3}} \) are specified in Section 5.5, and the algorithm ConvertToVOLE for creating the small VOLE instances is in Section 5.4.

We defer the CRT-based VOLECommit and VOLEReconstruct algorithms until Section 6. They use the BAVC and small-VOLE components defined here to construct VOLE correlations for witness bits in \( \mathbb{F}_2 \) and masks in \( \mathbb{F}_{2^\lambda} \).

The parameters used by the BAVC and small-VOLE components are listed in Table 5.1. The BAVC uses one global GGM tree with \( L = \sum_{i=0}^{\tau-1} N_i \) leaves. Its leaves are partitioned into \( \tau \) BAVC vectors. The \( i \)-th vector contains \( N_i = 2^{d_i} \) leaves, where \( d_i \) is the hidden-index bit length and the number of binary VOLE columns returned by ConvertToVOLE for small-VOLE instance \( i \).

| Parameter | Formula | Description |
| --- | --- | --- |
| \( n_{\mathsf{leafcom}} \) | 3 for \( \mathsf{FAEST} \), 2 for \( \mathsf{FAEST\text{-}EM} \) | Number of \( \lambda \)-bit blocks in each leaf commitment |
| \( n_{\varDelta} \) | \( \lambda - w_{\mathsf{grind}} \) | Number of non-grinding challenge bits |
| \( \tau_1 \) | \( n_{\varDelta} \bmod \tau \) | Number of larger small-VOLE instances |
| \( \tau_0 \) | \( \tau - \tau_1 \) | Number of smaller small-VOLE instances |
| \( k \) | \( \lfloor n_{\varDelta}/\tau \rfloor + 1 \) | Bit length of larger small-VOLE instances |
| \( d_i \) | \( \begin{cases} k & \text{if } i < \tau_1, \\ k-1 & \text{otherwise} \end{cases} \) | Hidden-index bit length and number of binary VOLE columns for instance \( i \) |
| \( d_0 \) | \( \max_{i \in [0..\tau)} d_i \) | Maximum hidden-index bit length; each CRT-mask block is allocated \( d_0 \) rows |
| \( N_i \) | \( 2^{d_i} \) | Number of leaves in small-VOLE instance \( i \) |
| \( L \) | \( \sum_{i=0}^{\tau-1} N_i = \tau_1 2^k + \tau_0 2^{k-1} \) | Number of leaves in the GGM tree |
| \( n_{\mathsf{mask}} \) | \( (d_{\mathsf{zk}} - 1) + 4 \) | Number of CRT-generated field-mask correlations: \( d_{\mathsf{zk}} - 1 \) for QuickSilver and 4 for VOLE Hash |
| \( \hat{\ell} \) | \( \ell + n_{\mathsf{mask}} d_0 \) | Binary length of each vector produced by ConvertToVOLE: \( \ell \) witness rows + \( n_{\mathsf{mask}} \) CRT-mask blocks of \( d_0 \) rows |

**Table 5.1:** Extra parameters used in the VOLE-in-the-head components of FAEST

### 5.1 Building Blocks for BAVC and FAEST Commitments

Before describing the main \( \mathsf{BAVC} \) scheme, we give some auxiliary algorithms.

- \( \mathsf{BAVC}.\mathsf{PosInTree} \). It uses the fact that each leaf node in the GGM tree corresponds to exactly one position \( (i, j) \) in the \( \tau \) vectors. More specifically, the function maps a pair \( (i, j) \), corresponding to the position \( j \) in the vector \( i \) out of \( \tau \) total vectors, to a unique leaf index \( \alpha \in [L-1..2L-1) \).
- \( \mathsf{FAEST}.\mathsf{LeafHash} \). It describes the hash used in \( \mathsf{FAEST}.\mathsf{LeafCommit} \). To build the hash, it maps the public commitment key \( \mathsf{uhash} \in \{0,1\}^{3\lambda} \) and the input vector \( \mathbf{x} = (\mathbf{x}_0, \mathbf{x}_1) \in \{0,1\}^{\lambda} \times \{0,1\}^{3\lambda} \) into field elements \( u, x_0, x_1 \in \mathbb{F}_{2^{3\lambda}} \). Then it computes the hash \( h = x_0 \cdot u + x_1 \in \mathbb{F}_{2^{3\lambda}} \), and finally converts back to bits. Note that the first input \( x_0 \) is the derived leaf seed \( \mathsf{sd} \), while \( x_1 \) is the remaining \( 3\lambda \)-bit PRG output.

<!-- PDF page 27 -->

\( \mathsf{BAVC}.\mathsf{PosInTree}(i, j) \)

**Input:** \( i \in [0..\tau) \), \( j \in [0..N_i) \) \
**Output:** \( \alpha \in [L-1..2L-1) \) \
1: **if** \( j < 2^{k-1} \) **then** \
2: &emsp;**return** \( L - 1 + \tau j + i \) \
3: **else** \
4: &emsp;**return** \( L - 1 + \tau 2^{k-1} + \tau_1 (j \bmod 2^{k-1}) + i \)

**Fig. 5.2:** Leaf position utility function in \( \mathsf{BAVC} \)

\( \mathsf{FAEST}.\mathsf{LeafHash}(\mathsf{uhash}, \mathbf{x}) \)

**Input:** \( \mathsf{uhash} \in \{0,1\}^{3\lambda}, \mathbf{x} = (\mathbf{x}_0, \mathbf{x}_1) \in \{0,1\}^{\lambda} \times \{0,1\}^{3\lambda} \) \
**Output:** \( \mathbf{h} \in \{0,1\}^{3\lambda} \) \
1: \( u \leftarrow \mathsf{ToField}(\mathsf{uhash}, 3\lambda) \) \
2: \( x_0 \leftarrow \mathsf{ToField}(\mathbf{x}_0 \Vert 0^{2\lambda}, 3\lambda) \) \
3: \( x_1 \leftarrow \mathsf{ToField}(\mathbf{x}_1, 3\lambda) \) \
4: \( h \leftarrow x_0 \cdot u + x_1 \) \
5: \( \mathbf{h} \leftarrow \mathsf{ToBits}(h) \) \
6: **return** \( \mathbf{h} \)

\( \mathsf{FAEST}.\mathsf{LeafCommit}(r, \mathsf{iv}, \mathsf{twk}, \mathsf{uhash}) \)

**Input:** \( r \in \{0,1\}^{\lambda}, \mathsf{iv} \in \{0,1\}^{128} \) \
&emsp;&emsp;\( \mathsf{twk} \in \{0,1\}^{32}, \mathsf{uhash} \in \{0,1\}^{3\lambda} \) \
**Output:** \( \mathsf{sd} \in \{0,1\}^{\lambda}, \mathsf{com} \in \{0,1\}^{3\lambda} \) \
1: \( (\mathsf{sd}, \mathbf{x}_1) \leftarrow \mathsf{PRG}(r, \mathsf{iv}, \mathsf{twk}; 4\lambda) \) \
2: \( \mathsf{com} \leftarrow \mathsf{LeafHash}(\mathsf{uhash}, (\mathsf{sd}, \mathbf{x}_1)) \) \
3: **return** \( (\mathsf{sd}, \mathsf{com}) \)

\( \mathsf{FAEST\text{-}EM}.\mathsf{LeafCommit}(r, \mathsf{iv}, \mathsf{twk}) \)

**Input:** \( r \in \{0,1\}^{\lambda}, \mathsf{iv} \in \{0,1\}^{128}, \mathsf{twk} \in \{0,1\}^{32} \) \
**Output:** \( \mathsf{sd} \in \{0,1\}^{\lambda}, \mathsf{com} \in \{0,1\}^{2\lambda} \) \
1: \( \mathsf{com} \leftarrow \mathsf{PRG}(r, \mathsf{iv}, \mathsf{twk}; 2\lambda) \) \
2: \( \mathsf{sd} \leftarrow r \) \
3: **return** \( (\mathsf{sd}, \mathsf{com}) \)

**Fig. 5.3:** New AES-based leaf commitment functions for BAVC

- \( \mathsf{FAEST}.\mathsf{LeafCommit} \). This functions expands a \( \lambda \)-bit seed \( r \) via PRG into \( 4\lambda \) bits. The first block of \( \lambda \) bits becomes leaf \( \mathsf{sd} \); the other \( 3\lambda \) bits \( \mathbf{x}_1 \), combined with an additional \( \mathsf{uhash} \) input, are processed by \( \mathsf{FAEST}.\mathsf{LeafHash} \) to produce a \( 3\lambda \)-bit commitment.
- \( \mathsf{FAEST\text{-}EM}.\mathsf{LeafCommit} \). This simpler variant of LeafCommit calls PRG on \( (r, \mathsf{iv}, \mathsf{twk}) \), but only requests \( 2\lambda \) bits of output. It returns the original seed \( r \) as leaf seed and uses the \( 2\lambda \)-bit PRG output directly as the commitment.

### 5.2 Batch All-but-One Vector Commitments

In this section we describe our BAVC algorithms given in Figure 5.4 and Figure 5.5.

\( \mathsf{BAVC}.\mathsf{Commit} \). It generates a batch vector commitment as follows. It starts by generating seeds for each internal node of a GGM tree using PRG (Figure 3.6). The resulting tree has \( L \) leaves, enough to cover all positions across the \( \tau \) vectors. For each leaf, a leaf commitment function LeafCommit is called, producing both a leaf seed \( \mathsf{sd}_{i,j} \) and a commitment \( \mathsf{com}_{i,j} \). The algorithm then groups these commitments by vector, i.e., for each \( i \in [0..\tau-1] \), it collects \( \{\mathsf{com}_{i,j}\}_{j=0}^{N_i-1} \) and hashes them together obtaining

<!-- PDF page 28 -->

\( h_i \). The final commitment \( \mathsf{com} \) is the hash of all \( \tau \) commitments \( h_0, \ldots, h_{\tau-1} \). The algorithm returns (1) the commitment \( \mathsf{com} \), (2) the full collection of GGM seeds and leaf commitments in \( \mathsf{decom} \) for later decommitment, and (3) the leaf seeds \( \mathsf{sd}_{i,j} \), \( i \in [0..\tau) \) and \( j \in [0..N_i) \).

\( \mathsf{BAVC}.\mathsf{Open} \). Given opening values \( \varDelta_i, i \in [0..\tau-1] \), to keep hidden in each of the \( \tau \) committed vectors, this algorithm produces a “partial opening” \( \mathsf{decom}_I \). It does so by marking the unopened leaves in the GGM tree and revealing the seeds on those internal nodes that suffice to reconstruct all other leaves. If the chosen pattern of hidden leaves is too large to open within a threshold \( T_{\mathsf{open}} \), the algorithm aborts. Otherwise, the revealed seeds and unopened leaf commitments are collected as \( \mathsf{decom}_I \).

\( \mathsf{BAVC}.\mathsf{Reconstruct} \). This algorithm takes the partial opening \( \mathsf{decom}_I \), along with the index vector \( I = (\varDelta_0, \ldots, \varDelta_{\tau-1}) \), and reconstructs every leaf except those at the unopened positions. Specifically, it parses the revealed seeds from \( \mathsf{decom}_I \), walks up the GGM tree to recover missing seeds, and re-computes the per-leaf commitments \( \mathsf{com}_{i,j} \). The final output is (1) the recomputed commitment \( \mathsf{com} \) and (2) the set of seeds for all opened leaves.

### 5.3 BAVC Correctness

We show that the BAVC scheme presented in the previous section satisfies *correctness with aborts*. Informally, by “correctness,” we mean that if Open returns a non-\( \bot \) partial opening for an index vector \( I = (\varDelta_0, \ldots, \varDelta_{\tau-1}) \), thenReconstruct indeed recovers the original commitment \( \mathsf{com} \) and the correct seeds of all non-hidden leaves.

**Proposition 5.1 (\( \mathsf{BAVC} \) Correctness with Aborts).** Let \( \mathsf{BAVC} \) be the batch all-but-one vector commitment scheme described in Figure 5.4 and Figure 5.5. Then

\[
\begin{aligned}
&\forall (\mathsf{com}, \mathsf{decom}, \big((\mathsf{sd}_{i,j})_{j \in [0..N_i)}\big)_{i \in [0..\tau)}) \leftarrow \mathsf{BAVC}.\mathsf{Commit}(r, \mathsf{iv}; \mathtt{param}, \mathtt{param}_{\mathsf{VOLE}}), \text{ where} \\
&r \leftarrow \{0,1\}^{\lambda} \text{ is the root seed, } \mathsf{iv} \leftarrow \{0,1\}^{128} \text{ is an AES-CTR IV, } \mathtt{param}, \mathtt{param}_{\mathsf{VOLE}} \\
&\text{are public parameters, and } \forall I = (\varDelta_0, \ldots, \varDelta_{\tau-1}) \in [0..N_0) \times \cdots \times [0..N_{\tau-1}), \text{ so that} \\
&\mathsf{decom}_I \leftarrow \mathsf{BAVC}.\mathsf{Open}(\mathsf{decom}, I; \mathtt{param}, \mathtt{param}_{\mathsf{VOLE}}),
\end{aligned}
\]

if Open does not abort (so that \( \mathsf{decom}_I \ne \bot \)), then

\[
\mathsf{BAVC}.\mathsf{Reconstruct}(\mathsf{decom}_I, I, \mathsf{iv}; \mathtt{param}, \mathtt{param}_{\mathsf{VOLE}}) = \Big(\mathsf{com}, \big((\mathsf{sd}_{i,j})_{j \in [0..N_i) \setminus \{\varDelta_i\}}\big)_{i \in [0..\tau)}\Big) .
\]

*Proof.* (Sketch.) We prove that any \( \mathsf{decom}_I \ne \bot \) output by \( \mathsf{BAVC}.\mathsf{Open} \) contains exactly the information needed for \( \mathsf{BAVC}.\mathsf{Reconstruct} \) to re-compute and recover every unhidden leaf’s seed \( (\mathsf{sd}_{i,j}, j \ne \varDelta_i) \), as well as re-compute the final hash \( \mathsf{com} \).

First, we recall from \( \mathsf{BAVC}.\mathsf{Commit} \) (Figure 5.4) that each internal node seed \( k_\alpha \) of the GGM tree is expanded via a deterministic pseudorandom generator:

\[
(k_{2\alpha+1}, k_{2\alpha+2}) \leftarrow \mathsf{PRG}(k_\alpha, \mathsf{iv}, \alpha;\, 2\lambda).
\]

Hence, if the same node \( \alpha \) and parent seed \( k_\alpha \) appear in two different executions, they will produce the same child seeds. This implies that all node seeds in the unhidden part of the tree are fixed as soon as we fix \( k_0 = r \) and the expansions up to those unhidden nodes.

When \( \mathsf{BAVC}.\mathsf{Open}(\mathsf{decom}, I) \) runs, it marks the leaf corresponding to \( \mathsf{BAVC}.\mathsf{PosInTree}(i, \varDelta_i) \) for each vector \( i \) as “hidden” and includes exactly the subset of child seeds needed to re-derive all other leaves. This selective opening does not give out the seeds on a path if that path leads to a fully hidden leaf. The algorithm also checks that the total size of revealed seeds stays below some threshold \( T_{\mathsf{open}} \); if not, it aborts with \( \bot \). Concretely, in the final partial decommitment \( \mathsf{decom}_I \), generated in \( \mathsf{BAVC}.\mathsf{Open} \), we see:

<!-- PDF page 29 -->

\( \mathsf{BAVC}.\mathsf{Commit}(r, \mathsf{iv}; \mathtt{param}, \mathtt{param}_{\mathsf{VOLE}}) \)

**Input:** \( r \in \{0,1\}^{\lambda} \), \( \mathsf{iv} \in \{0,1\}^{128} \) \
**Output:** \( \mathsf{com} \in \{0,1\}^{2\lambda} \), \( \mathsf{decom} \in \{0,1\}^{(2L-1)\lambda + n_{\mathsf{leafcom}}\lambda L} \), \( \big((\mathsf{sd}_{i,j})_{j \in [0..N_i)}\big)_{i \in [0..\tau)} \in (\{0,1\}^{\lambda})^L \) \
1: **if** variant is \( \mathsf{FAEST\text{-}}\lambda \) **then** \
2: &emsp;\( \mathsf{uhash} \leftarrow \mathsf{H}_0(\mathsf{iv}) \) \
3: \( k_0 \leftarrow r \) \
4: **for** \( \alpha \in [0..L-2] \) **do** \
5: &emsp;\( (k_{2\alpha+1}, k_{2\alpha+2}) \leftarrow \mathsf{PRG}(k_\alpha, \mathsf{iv}, \alpha; 2\lambda) \) \
6: **for** \( i \in [0..\tau) \) **do** \
7: &emsp;**for** \( j \in [0..N_i) \) **do** \
8: &emsp;&emsp;\( \alpha \leftarrow \mathsf{BAVC}.\mathsf{PosInTree}(i, j) \) \
9: &emsp;&emsp;**if** variant is \( \mathsf{FAEST\text{-}}\lambda \) **then** \
10: &emsp;&emsp;&emsp;\( (\mathsf{sd}_{i,j}, \mathsf{com}_{i,j}) \leftarrow \mathsf{FAEST}.\mathsf{LeafCommit}(k_\alpha, \mathsf{iv}, i+L-1, \mathsf{uhash}) \) \
11: &emsp;&emsp;**else** \
12: &emsp;&emsp;&emsp;\( (\mathsf{sd}_{i,j}, \mathsf{com}_{i,j}) \leftarrow \mathsf{FAEST\text{-}EM}.\mathsf{LeafCommit}(k_\alpha, \mathsf{iv}, i+L-1) \) \
13: &emsp;\( h_i \leftarrow \mathsf{H}_1(\mathsf{com}_{i,0} \Vert \cdots \Vert \mathsf{com}_{i,N_i-1}) \) \
14: \( \mathsf{com} \leftarrow \mathsf{H}_1(h_0 \Vert \cdots \Vert h_{\tau-1}) \) \
15: \( \mathsf{decom} \leftarrow \Big((k_\alpha)_{\alpha \in [0..2L-1)}, \big((\mathsf{com}_{i,j})_{j \in [0..N_i)}\big)_{i \in [0..\tau)}\Big) \) \
16: **return** \( (\mathsf{com}, \mathsf{decom}, (\mathsf{sd}_{i,0}, \ldots, \mathsf{sd}_{i,N_i-1})_{i \in [0..\tau)}) \)

\( \mathsf{BAVC}.\mathsf{Open}(\mathsf{decom}, I = (\varDelta_0, \ldots, \varDelta_{\tau-1}); \mathtt{param}, \mathtt{param}_{\mathsf{VOLE}}) \)

**Input:** \( \mathsf{decom} \in \{0,1\}^{(2L-1)\lambda + n_{\mathsf{leafcom}}\lambda L} \), \( I \in [0..N_0) \times \cdots \times [0..N_{\tau-1}) \) \
**Output:** \( \mathsf{decom}_I \in \{0,1\}^{n_{\mathsf{leafcom}}\lambda\tau + T_{\mathsf{open}}\lambda} \cup \{\bot\} \) \
1: Parse \( \mathsf{decom} := \Big((k_\alpha)_{\alpha \in [0..2L-1)}, \big((\mathsf{com}_{i,j})_{j \in [0..N_i)}\big)_{i \in [0..\tau)}\Big) \) \
2: // Initialize the opening with the \( \tau \) hidden leaf commitments \
3: \( \mathsf{decom}_I \leftarrow (\mathsf{com}_{0,\varDelta_0}, \ldots, \mathsf{com}_{\tau-1,\varDelta_{\tau-1}}) \) \
4: // Mark the tree nodes that must remain hidden \
5: \( S \leftarrow 0^{2L-1} \in \{0,1\}^{2L-1} \) \
6: \( n_h \leftarrow 0 \) // number of marked hidden nodes \
7: **for** \( i \in [0..\tau) \) **do** \
8: &emsp;// Mark the hidden leaf and all its unmarked ancestors \
9: &emsp;\( \alpha \leftarrow \mathsf{BAVC}.\mathsf{PosInTree}(i, \varDelta_i) \) \
10: &emsp;\( S[\alpha] \leftarrow 1 \) \
11: &emsp;\( n_h \leftarrow n_h + 1 \) \
12: &emsp;**while** \( \alpha > 0 \) and \( S[\lfloor (\alpha-1)/2 \rfloor] = 0 \) **do** \
13: &emsp;&emsp;\( \alpha \leftarrow \lfloor (\alpha-1)/2 \rfloor \) \
14: &emsp;&emsp;\( S[\alpha] \leftarrow 1 \) \
15: &emsp;&emsp;\( n_h \leftarrow n_h + 1 \) \
16: **if** \( n_h - 2\tau + 1 > T_{\mathsf{open}} \) **then** \
17: &emsp;**return** \( \bot \) \
18: // Add the boundary sibling nodes to the opening \
19: **for** \( i = L-2 \) to 0 **do** \
20: &emsp;**if** \( S[2i+1] \oplus S[2i+2] = 1 \) **then** \
21: &emsp;&emsp;\( \alpha \leftarrow 2i + 1 + S[2i+1] \) \
22: &emsp;&emsp;Append \( k_\alpha \) to \( \mathsf{decom}_I \) \
23: Zero-append \( \mathsf{decom}_I \) to length \( n_{\mathsf{leafcom}} \lambda\tau + T_{\mathsf{open}} \lambda \) bits \
24: **return** \( \mathsf{decom}_I \)

**Fig. 5.4:** Commit and open algorithms for the batch all-but-one vector commitment.

<!-- PDF page 30 -->

\( \mathsf{BAVC}.\mathsf{Reconstruct}(\mathsf{decom}_I, I = (\varDelta_0, \ldots, \varDelta_{\tau-1}), \mathsf{iv}; \mathtt{param}, \mathtt{param}_{\mathsf{VOLE}}) \)

**Input:** \( \mathsf{decom}_I \in \{0,1\}^{n_{\mathsf{leafcom}}\lambda\tau + T_{\mathsf{open}}\lambda}, I \in [0..N_0) \times \cdots \times [0..N_{\tau-1}) \) \
**Output:** \( \mathsf{com} \in \{0,1\}^{2\lambda} \) and \( L - \tau \) seeds in \( \{0,1\}^{\lambda} \) \
1: Parse \( \mathsf{decom}_I = (\mathsf{com}_{0,\varDelta_0}, \ldots, \mathsf{com}_{\tau-1,\varDelta_{\tau-1}}, \mathsf{nodes}) \) \
2: **if** variant is \( \mathsf{FAEST\text{-}}\lambda \) **do** \
3: &emsp;\( \mathsf{uhash} \leftarrow \mathsf{H}_0(\mathsf{iv}) \) \
4: // Mark tree nodes that are not revealed \
5: \( S \leftarrow 0^{2L-1} \in \{0,1\}^{2L-1} \) \
6: **for** \( i \in [0..\tau) \) **do** \
7: &emsp;// Mark each unopened leaf node \
8: &emsp;\( \alpha \leftarrow \mathsf{BAVC}.\mathsf{PosInTree}(i, \varDelta_i) \) \
9: &emsp;\( S[\alpha] \leftarrow 1 \) \
10: // Walk up the tree, copying nodes from \( \mathsf{decom}_I \) \
11: **for** \( i = L-2 \) to 0 **do** \
12: &emsp;\( S[i] \leftarrow S[2i+1] \vee S[2i+2] \) \
13: &emsp;// If exactly one child has been opened, take seed from the opening \
14: &emsp;**if** \( S[2i+1] \oplus S[2i+2] = 1 \) **then** \
15: &emsp;&emsp;**if** \( \mathsf{nodes} \) is empty **then** \
16: &emsp;&emsp;&emsp;**return** \( \bot \) \
17: &emsp;&emsp;\( \alpha \leftarrow 2i + 1 + S[2i+1] \) \
18: &emsp;&emsp;Parse \( \mathsf{nodes} = (k_\alpha, \mathsf{nodes}') \) // Extract node \( k_\alpha \in \{0,1\}^{\lambda} \) \
19: &emsp;&emsp;\( \mathsf{nodes} \leftarrow \mathsf{nodes}' \) \
20: **if** \( \mathsf{nodes} \) is not all zeroes **then** \
21: &emsp;**return** \( \bot \) \
22: // Expand the tree \
23: **for** \( i \in [0..L-1) \) **do** \
24: &emsp;**if** \( S[i] = 0 \) **do** \
25: &emsp;&emsp;\( (k_{2i+1}, k_{2i+2}) \leftarrow \mathsf{PRG}(k_i, \mathsf{iv}, i; 2\lambda) \) \
26: **for** \( i \in [0..\tau) \) **do** \
27: &emsp;**for** \( j \in [0..N_i) \) **do** \
28: &emsp;&emsp;\( \alpha \leftarrow \mathsf{BAVC}.\mathsf{PosInTree}(i, j) \) \
29: &emsp;&emsp;**if** \( S[\alpha] = 1 \) **then** \
30: &emsp;&emsp;&emsp;\( h_{i,j} \leftarrow \mathsf{com}_{i,j} \) \
31: &emsp;&emsp;**else** \
32: &emsp;&emsp;&emsp;**if** variant is \( \mathsf{FAEST\text{-}}\lambda \) **then** \
33: &emsp;&emsp;&emsp;&emsp;\( (\mathsf{sd}_{i,j}, h_{i,j}) \leftarrow \mathsf{FAEST}.\mathsf{LeafCommit}(k_\alpha, \mathsf{iv}, i+L-1, \mathsf{uhash}) \) \
34: &emsp;&emsp;&emsp;**else** \
35: &emsp;&emsp;&emsp;&emsp;\( (\mathsf{sd}_{i,j}, h_{i,j}) \leftarrow \mathsf{FAEST\text{-}EM}.\mathsf{LeafCommit}(k_\alpha, \mathsf{iv}, i+L-1) \) \
36: &emsp;\( h_i \leftarrow \mathsf{H}_1(h_{i,0} \Vert \ldots \Vert h_{i,N_i-1}) \) \
37: \( \mathsf{com} \leftarrow \mathsf{H}_1(h_0 \Vert \ldots \Vert h_{\tau-1}) \) \
38: **return** \( \Big(\mathsf{com}, \big((\mathsf{sd}_{i,j})_{j \in [0..N_i) \setminus \{\varDelta_i\}}\big)_{i \in [0..\tau)}\Big) \)

**Fig. 5.5:** Reconstruction algorithm for batch all-but-one vector commitment

<!-- PDF page 31 -->

1. The \( \tau \) hidden leaf commitments \( \{\mathsf{com}_{i,\varDelta_i}\}_{i=0}^{\tau-1} \).
2. The seeds of children at internal nodes having “exactly one hidden child.” These seeds allow re-expansion of the unmarked subtrees, but do not reveal the seeds on the fully hidden paths.

Hence \( \mathsf{decom}_I \ne \bot \) implies \( \mathsf{BAVC}.\mathsf{Open} \) has given the verifier *sufficient* information to re-derive all unhidden leaves.

When Reconstruct is called on input \( \mathsf{decom}_I \), it does as follows:

- (a) It parses the hidden leaf commitments \( \{\mathsf{com}_{i,\varDelta_i}\} \);
- (b) It re-expands the unhidden portion of the GGM tree from the revealed node seeds;
- (c) It runs the same leaf-commit function to get \( (\mathsf{sd}_{i,j}, \mathsf{com}_{i,j}) \) for \( j \ne \varDelta_i \). All expansions are deterministic, so by comparing with \( \mathsf{BAVC}.\mathsf{Commit} \)’s expansions, one sees that \( \mathsf{sd}_{i,j} \) and \( \mathsf{com}_{i,j} \) must coincide for the unhidden leaves.

Finally, \( \mathsf{BAVC}.\mathsf{Reconstruct} \) re-computes the vector-level partial commitments

\[
h_i = \mathsf{H}_1\big(\mathsf{com}_{i,0} \Vert \cdots \Vert \mathsf{com}_{i,N_i-1}\big)
\]

and concatenates them, hashing again:

\[
\mathsf{com}' = \mathsf{H}_1\big(h_0 \Vert \ldots \Vert h_{\tau-1}\big).
\]

For unhidden leaves, \( \mathsf{com}_{i,j} \) are precisely the ones re-derived before. For the hidden leaves, the partial opening \( \mathsf{decom}_I \) has already included the correct commitments \( \mathsf{com}_{i,\varDelta_i} \). Therefore the complete ordered family \( \big((\mathsf{com}_{i,j})_{j \in [0..N_i)}\big)_{i \in [0..\tau)} \) matches the family from \( \mathsf{BAVC}.\mathsf{Commit} \). For every \( i \), the hidden commitment \( \mathsf{com}_{i,\varDelta_i} \) comes from the opening, while all the other commitments are recomputed. Hence \( \mathsf{com}' = \mathsf{com} \).

Other than the commitment \( \mathsf{com} \), the \( \mathsf{BAVC}.\mathsf{Reconstruct} \) algorithm also returns \( \big((\mathsf{sd}_{i,j})_{j \in [0..N_i) \setminus \{\varDelta_i\}}\big)_{i \in [0..\tau)} \) as re-derived from the GGM expansions and leaf commits. By the same argument as before, each such \( \mathsf{sd}_{i,j} \) is the same as in \( \mathsf{BAVC}.\mathsf{Commit} \). The hidden leaf seeds are not returned by \( \mathsf{BAVC}.\mathsf{Reconstruct} \). This proves correctness whenever \( \mathsf{BAVC}.\mathsf{Open} \) does not abort. \(\square\)

### 5.4 Seed Expansion and Conversion to VOLE

After committing to \( N \) random seeds using the all-but-one vector commitment, each seed is expanded by PRG to a vector in \( \mathbb{F}_2^{\hat{\ell}} \). The set of \( N \) vectors is then converted into a VOLE correlation over \( \mathbb{F}_N \), for \( N = 2^d \), which we represent as \( d \) VOLE correlations over \( \mathbb{F}_2 \). Recall from Section 2.1 that this conversion requires the signer to compute, in \( \mathbb{F}_N \)

\[
\mathbf{u} = \sum_{i=0}^{N-1} \mathsf{PRG}(\mathsf{sd}_i), \quad \mathbf{v} = \sum_{i=0}^{N-1} i \cdot \mathsf{PRG}(\mathsf{sd}_i),
\]

where PRG expands each seed to a vector in \( \{0,1\}^{\hat{\ell}} \) and \( i \) is viewed as an element of \( \mathbb{F}_N \). The verifier, when given some index \( \varDelta \) and \( \mathsf{sd}_i \) for all \( i \ne \varDelta \), will compute

\[
\mathbf{q} = \sum_{i \in [0..N) \setminus \{\varDelta\}} (\varDelta - i) \cdot \mathsf{PRG}(\mathsf{sd}_i)
\]

Instead of computing the above directly, the signer and verifier use a divide-and-conquer method [Roy22] to iteratively compute the vectors \( \mathbf{v}_j \) and \( \mathbf{q}_j \), which represent the \( j \)-th bits extracted from \( \mathbf{v}, \mathbf{q} \). This algorithm is shown in Figure 5.6.

This algorithm is run by the prover using all \( N \) seeds \( \mathsf{sd}_i \), while the verifier will run the same algorithm where one of the seeds is unknown. It therefore sets one of the seeds

<!-- PDF page 32 -->

\( \mathsf{ConvertToVOLE}(\mathsf{sd}_0, \ldots, \mathsf{sd}_{N-1}, \mathsf{iv}, \mathsf{twk}; \hat{\ell}) \)

**Input:** \( \mathsf{sd}_0 \in \{0,1\}^{\lambda} \cup \{\bot\},\ \mathsf{sd}_i \in \{0,1\}^{\lambda} \) for \( i \in [1..N),\ \mathsf{iv} \in \{0,1\}^{128},\ \mathsf{twk} \in \{0,1\}^{32},\ \hat{\ell} \in \mathbb{N},\ N = 2^d \) \
**Output:** \( (\mathbf{u}, \mathbf{v}_0, \ldots, \mathbf{v}_{d-1}) \in (\mathbb{F}_2^{\hat{\ell}})^{d+1} \) \
1: \( d \leftarrow \log_2 N \) \
2: \( \mathbf{r}_{0,0} := 0^{\hat{\ell}} \) **if** \( \mathsf{sd}_0 = \bot \) **else** \( \mathsf{PRG}(\mathsf{sd}_0, \mathsf{iv}, \mathsf{twk}; \hat{\ell}) \) \
3: **for** \( i \in [1..N) \) **do** \
4: &emsp;\( \mathbf{r}_{0,i} := \mathsf{PRG}(\mathsf{sd}_i, \mathsf{iv}, \mathsf{twk}; \hat{\ell}) \) \
5: \( \mathbf{v}_0 := \cdots := \mathbf{v}_{d-1} := 0^{\hat{\ell}} \) \
6: **for** \( j \in [0..d) \) **do** \
7: &emsp;**for** \( i \in [0..N/2^{j+1}) \) **do** \
8: &emsp;&emsp;\( \mathbf{v}_j := \mathbf{v}_j \oplus \mathbf{r}_{j,2i+1} \) \
9: &emsp;&emsp;\( \mathbf{r}_{j+1,i} := \mathbf{r}_{j,2i} \oplus \mathbf{r}_{j,2i+1} \) \
10: \( \mathbf{u} := \mathbf{r}_{d,0} \) \
11: **return** \( (\mathbf{u}, \mathbf{v}_0, \ldots, \mathbf{v}_{d-1}) \in (\mathbb{F}_2^{\hat{\ell}})^{d+1} \)

**Fig. 5.6:** Seed expansion and conversion to VOLE

to \( \bot \) and ignores the \( \mathbf{u} \) part of the output. For correctness, the verifier must additionally permute its seeds according to the permutation \( i \mapsto i \oplus \varDelta \).

When run by prover and verifier on consistent inputs, the ConvertToVOLE algorithm gives the following correlation guarantee.

**Proposition 5.2.** Let \( N = 2^d \), let \( \varDelta \in [0..N) \), and let \( (\mathsf{sd}_0, \ldots, \mathsf{sd}_{N-1}) \in (\{0,1\}^{\lambda})^N \). Define \( \mathsf{sd}'_0 := \bot \) and \( \mathsf{sd}'_i := \mathsf{sd}_{i \oplus \varDelta} \) for every \( i \in [1..N) \). Here \( i \oplus \varDelta \) denotes bitwise XOR of the \( d \)-bit binary representations of the two indices. Let \( \mathsf{iv} \in \{0,1\}^{128} \) and \( \mathsf{twk} \in \{0,1\}^{32} \), and use the same values in both executions. Then, if

\[
(\delta_0, \ldots, \delta_{d-1}) := \mathsf{BitDec}(\varDelta, d), (\mathbf{u}, \mathbf{v}_0, \ldots, \mathbf{v}_{d-1}) := \mathsf{ConvertToVOLE}(\mathsf{sd}_0, \ldots, \mathsf{sd}_{N-1}, \mathsf{iv}, \mathsf{twk}; \hat{\ell}),
\]

and

\[
(\mathbf{u}', \mathbf{q}_0, \ldots, \mathbf{q}_{d-1}) := \mathsf{ConvertToVOLE}(\mathsf{sd}'_0, \ldots, \mathsf{sd}'_{N-1}, \mathsf{iv}, \mathsf{twk}; \hat{\ell}),
\]

it holds that

\[
\mathbf{q}_j = \mathbf{v}_j \oplus \delta_j \cdot \mathbf{u}, \quad \text{for } j \in [0..d).
\]

*Proof.* For convenience, we will consider the inputs of the algorithm with the PRG already applied, i.e. view the strings \( \mathbf{r}_{0,0}, \ldots, \mathbf{r}_{0,N-1} \) as the prover’s input. Denoting the verifier’s input by \( \mathbf{r}'_{0,1}, \ldots, \mathbf{r}'_{0,N-1} \), so it holds that \( \mathbf{r}'_{0,i} = \mathbf{r}_{0,i \oplus \varDelta} \) for all \( i > 0 \).

First, we consider the \( \mathbf{r}_{j,i} \) values computed by the prover. For the value \( \mathbf{r}_{1,i} \) we see that \( \mathbf{r}_{1,0} = \mathbf{r}_{0,0} \oplus \mathbf{r}_{0,1} \), \( \mathbf{r}_{1,1} = \mathbf{r}_{0,2} \oplus \mathbf{r}_{0,3} \) etc. Hence for \( \mathbf{r}_{2,0} \) we obtain \( \mathbf{r}_{2,0} = \mathbf{r}_{1,0} \oplus \mathbf{r}_{1,1} = \mathbf{r}_{0,0} \oplus \cdots \oplus \mathbf{r}_{0,3} \). We can therefore write \( \mathbf{r}_{j,i} = \sum_{k=i \cdot 2^j}^{(i+1) \cdot 2^j - 1} \mathbf{r}_{0,k} \) and \( \mathbf{u} = \mathbf{r}_{d,0} = \mathbf{r}_{0,0} \oplus \cdots \oplus \mathbf{r}_{0,N-1} \).

We now argue correctness by induction on \( d \). With \( d = 1 \), the prover, on input \( (\mathbf{r}_{0,0}, \mathbf{r}_{0,1}) \), obtains output \( \mathbf{v}_0 = \mathbf{r}_{0,1} \) and \( \mathbf{u} = \mathbf{r}_{0,0} \oplus \mathbf{r}_{0,1} \). The verifier, on input \( (0^{\hat{\ell}}, \mathbf{r}'_{0,1} = \mathbf{r}_{0,1 \oplus \varDelta}) \), outputs \( \mathbf{q}_0 = \mathbf{r}_{0,1 \oplus \varDelta} \), which equals \( \mathbf{v}_0 \oplus \delta_0 \cdot \mathbf{u} \) as required. Suppose the algorithm is correct for inputs of length \( N/2 = 2^{d-1} \). We first show that the \( j = 0 \) output is correct for inputs of length \( N \). The prover’s relevant output is \( \mathbf{v}_0 = \bigoplus_{i=0}^{N/2-1} \mathbf{r}_{0,2i+1} \), the sum of all the odd-indexed \( \mathbf{r}_0 \) values. On the verifier’s side, if \( \delta_0 = 0 \) then \( \mathbf{q}_0 = \mathbf{v}_0 \). Otherwise, if \( \delta_0 = 1 \) then \( \mathbf{q}_0 \) is the sum of all the even-indexed \( \mathbf{r}_0 \) values, because for all \( i \in [0..N/2) \) we have \( \mathbf{r}'_{0,2i+1} = \mathbf{r}_{0,(2i+1) \oplus \varDelta} \), and \( (2i+1) \oplus \varDelta \) is even. It follows that \( \mathbf{q}_0 \oplus \mathbf{v}_0 = \bigoplus_{i=0}^{N-1} \mathbf{r}_{0,i} = \delta_0 \cdot \mathbf{u} \).

<!-- PDF page 33 -->

When \(j = 1\), we can see the remaining iterations as recursively running the same algorithm again, but on the set of \(N/2\) inputs \(\mathbf{r}_{1,0}, \ldots, \mathbf{r}_{1,N/2-1}\) by the prover and \(\mathbf{r}'_{1,0}, \ldots, \mathbf{r}'_{1,N/2-1}\) by the verifier. Let \(\varDelta' = \sum_{j=1}^{d-1} 2^{j-1} \delta_j\), so \(\varDelta = 2\varDelta' + \delta_0\). For \(i > 0\), it holds that

\[
\begin{aligned}
\mathbf{r}'_{1,i} = \mathbf{r}_{0,2i \oplus \varDelta} \oplus \mathbf{r}_{0,(2i+1) \oplus \varDelta} &= \mathbf{r}_{0,2i \oplus \varDelta} \oplus \mathbf{r}_{0,2i \oplus \varDelta \oplus 1} \\
&= \mathbf{r}_{0,2(i \oplus \varDelta')} \oplus \mathbf{r}_{0,2(i \oplus \varDelta') \oplus 1} = \mathbf{r}_{1,i \oplus \varDelta'}
\end{aligned}
\]

Therefore, in the recursive step, the verifier’s inputs for \(i > 0\) are a permutation of the prover’s, according to \(i \mapsto i \oplus \varDelta'\). The outputs \(\mathbf{q}_j\) for \(j \in [1..d)\) do not depend on \(\mathbf{r}'_{1,0}\), because index 0 has every remaining index bit equal to zero and is never included in the sums defining these output columns. Hence, for the purpose of computing \(\mathbf{q}_1, \ldots, \mathbf{q}_{d-1}\), we may replace \(\mathbf{r}'_{1,0}\) by \(0^{\hat{\ell}}\). By the induction hypothesis, it follows that the final outputs \(\mathbf{v}_j, \mathbf{q}_j\), for \(j = 1, \ldots, d-1\), satisfy \(\mathbf{q}_j = \mathbf{v}_j \oplus \delta_j \cdot \mathbf{u}\). \(\square\)

### 5.5 Challenge Decomposition.

Let \(\mathsf{chall} \in \{0,1\}^{\lambda}\), the procedures \(\mathsf{DecodeChall}_{\mathsf{3}}\) and \(\mathsf{DecodeAllChall}_{\mathsf{3}}\), shown in Figure 5.7, verify the grinding suffix and divide the first \(n_\varDelta = \lambda - w_{\mathsf{grind}}\) challenge bits among the \(\tau\) small-VOLE instances. For \(i \in [0..\tau)\), \(\mathsf{DecodeChall}_{\mathsf{3}}(\mathsf{chall}, i; \mathtt{param})\) returns the \(d_i\)-bit block assigned to instance \(i\), and \(\mathsf{DecodeAllChall}_{\mathsf{3}}\) converts all these blocks into \((\varDelta_0, \ldots, \varDelta_{\tau-1})\). The parameters \(\tau, \tau_1, \tau_0, k\) and \(w_{\mathsf{grind}}\) define precisely how \(\mathsf{chall}\) is split into different challenges. More precisely, for every \(i \in [0..\tau-1]\), \(\mathsf{DecodeAllChall}_{\mathsf{3}}\) compiles the full list of sub-challenges \(\varDelta_0, \ldots, \varDelta_{\tau-1}\) and returns them. Each \(\varDelta_i\) is thus derived by a distinct chunk of \(\mathsf{chall}\), mapped to either \(k\)-bit or \((k-1)\)-bit blocks according to whether \(i < \tau_1\) or \(i \ge \tau_1\). When \(\mathsf{DecodeAllChall}_{\mathsf{3}}\) is called, it begins by iterating over all \(i \in [0..\tau-1]\). For each \(i\), it calls \(\mathsf{DecodeChall}_{\mathsf{3}}(\mathsf{chall}, i; \mathtt{param})\). That function first checks whether \(i\) is within the valid range. If this is not the case, the procedure returns \(\bot\). Otherwise, it checks that the final \(w_{\mathsf{grind}}\) bits are zero and sets \(\mathsf{chall}' := \mathsf{chall}[0..\lambda - w_{\mathsf{grind}})\). Then the function branches on whether \(i < \tau_1\). In this way, each challenge sub-block can have either length \(k\) or \(k-1\), depending on which partition of \(\mathsf{chall}\) it falls into.

Once the appropriate substring indices are chosen, \(\mathsf{DecodeChall}_{\mathsf{3}}\) extracts the corresponding slice of \(\mathsf{chall}\) and returns it. The \(\mathsf{DecodeAllChall}_{\mathsf{3}}\) procedure then takes that returned bitstring, interprets it as an integer via NumRec, and stores it as \(\varDelta_i\).

\(\mathsf{DecodeChall}_{\mathsf{3}}(\mathsf{chall}, i; \mathtt{param})\)

1: **if** \(i \notin [0..\tau)\) **then** \
2: &emsp; **return** \(\bot\) \
3: **if** \(\mathsf{chall}[\lambda - w_{\mathsf{grind}}..\lambda) \ne 0^{w_{\mathsf{grind}}}\) **then** \
4: &emsp; **return** \(\bot\) \
5: \(\mathsf{chall}' \leftarrow \mathsf{chall}[0..\lambda - w_{\mathsf{grind}})\) \
6: **if** \(i < \tau_1\) **then** \
7: &emsp; \(\mathtt{lo} := i \cdot k\) \
8: **else** \
9: &emsp; \(t := i - \tau_1\) \
10 : &emsp; \(\mathtt{lo} := \tau_1 k + t(k-1)\) \
11 : **return** \(\mathsf{chall}'[\mathtt{lo}..\mathtt{lo} + d_i)\)

\(\mathsf{DecodeAllChall}_{\mathsf{3}}(\mathsf{chall}; \mathtt{param})\)

1: **for** \(i \in [0..\tau)\) **do** \
2: &emsp; \(b_i \leftarrow \mathsf{DecodeChall}_{\mathsf{3}}(\mathsf{chall}, i; \mathtt{param})\) \
3: &emsp; **if** \(b_i = \bot\) **then** \
4: &emsp;&emsp; **return** \(\bot\) \
5: &emsp; \(\varDelta_i \leftarrow \mathsf{NumRec}(d_i, b_i)\) \
6: **return** \((\varDelta_0, \ldots, \varDelta_{\tau-1})\)

**Fig. 5.7:** Challenge decoding algorithm

<!-- PDF page 34 -->

The CRT-based VOLECommit and VOLEReconstruct algorithms use these small-VOLE challenges and are specified in Section 6.

<!-- PDF page 35 -->

## 6 Creating VOLE Commitments and Masks with CRT

This section details the VOLECommit and VOLEReconstruct algorithms for creating and verifying VOLE correlations using the components from Section 5.

### 6.1 Overview.

The algorithms serve two purposes. Firstly, for the \(\ell\) witness bits, they create VOLE correlations for random bits over \(\mathbb{F}_2\), that is, random values \(u_j \in \mathbb{F}_2, v_j, q_j \in \mathbb{F}_{2^\lambda}\) such that \(q_j = v_j + u_j \cdot \varDelta\), where \(u_j, v_j\) are initially computed by the signer, then \(\varDelta \in \mathbb{F}_{2^\lambda}\) is derived from challenge \(\mathsf{chall}_3\), forcing the signer to open \(q_j\) to the verifier. These are correlations are set up by correcting each small-VOLE instance from ConvertToVOLE to use the same \(u_j\) bits, requiring \(\tau - 1\) correction bits per \(u_j\).

Secondly, we need to create VOLE *masks*, which are relations \(\bar{q}_j = \bar{v}_j + \bar{u}_j \cdot \varDelta\), where now \(\bar{u}_j\) is a uniform element of \(\mathbb{F}_{2^\lambda}\); these are used to mask the VOLE consistency check and the ZK constraint check. Previous versions of FAEST built up these masks bit-by-bit, by sending \(\tau - 1\) corrections *per bit* of \(\bar{u}_j\), for a total of \((\tau - 1)\lambda\) bits. This is, however, very wasteful. In particular, if we did a naive version of small-field VOLE-in-the-head using parallel repetition across the \(\tau\) instances — skipping the VOLE check — then these ZK masks would be much cheaper to generate, as they could be independent in each repetition. Unfortunately, that version would not be round-by-round sound, and we would lose much more from that than we would save from the cheaper masks. Instead, we devise a new way to generate the masks, which are VOLEs over \(\mathbb{F}_{2^\lambda}\), without having to build them up bit-by-bit from \(\mathbb{F}_2\) (subfield) VOLE.

**Generating VOLE Masks via CRT: the High-Level Idea.** To generate secret shares of \(\bar{\mathbf{u}}_m \cdot \varDelta\), where \(\bar{\mathbf{u}}_m \in \mathbb{F}_{2^\lambda}\) is the \(m\)-th field mask, the idea is to use CRT-based multiplication. Let \(P_\lambda(x)\) be the degree-\(\lambda\) irreducible polynomial used to represent \(\mathbb{F}_{2^\lambda}\) as \(\mathbb{F}_2[x]/P_\lambda(x)\), and let \(\hat{u}_m \in \mathbb{F}_2[x]\) and \(\hat{\varDelta} \in \mathbb{F}_2[x]\) be the polynomial representatives of \(\bar{\mathbf{u}}_m \in \mathbb{F}_{2^\lambda}\) and \(\varDelta \in \mathbb{F}_{2^\lambda}\). In this construction, \(\deg \hat{u}_m \le \lambda - 1\) and \(\deg \hat{\varDelta} < n_\varDelta = \lambda - w_{\mathsf{grind}}\).

Choose an integer \(s \ge \tau\), pairwise-coprime monic polynomials \(M_0(x), \ldots, M_{s-1}(x) \in \mathbb{F}_2[x]\) with \(\deg M_i = d_i\) for every \(i \in [0..\tau)\), and a multiplicity \(m_\infty \ge 0\) for the *place at infinity*, such that

\[
\sum_{j=0}^{s-1} \deg M_j + m_\infty = \lambda + n_\varDelta - 1 = 2\lambda - w_{\mathsf{grind}} - 1.
\]

Define \(M(x) := \prod_{j=0}^{s-1} M_j(x)\), of degree \(D := 2\lambda - w_{\mathsf{grind}} - 1 - m_\infty\). The product \(\hat{u}_m \hat{\varDelta}\) can be obtained as follows:

1. Compute each \(\hat{u}_m \hat{\varDelta} \bmod M_j\), for \(j \in [0..s)\).
2. Lift the individual products to the unique \(\hat{u}_m \hat{\varDelta} \bmod M\) using that \(\{M_i\}_i\) are pair-wise coprime.
3. If \(m_\infty > 0\), compute the residue of \(\hat{u}_m \hat{\varDelta}\) at the place at infinity with multiplicity \(m_\infty\), that is, its top \(m_\infty\) coefficients, and use these to recover \(\hat{u}_m \hat{\varDelta}\) from \(\hat{u}_m \hat{\varDelta} \bmod M\).

When \(m_\infty = 0\) we have \(\deg(\hat{u}_m \hat{\varDelta}) < \deg M\), so reduction modulo \(M\) does not wrap around and \(\hat{u}_m \hat{\varDelta} \bmod M\) already equals \(\hat{u}_m \hat{\varDelta}\) over \(\mathbb{F}_2[x]\). For \(m_\infty > 0\) the two kinds of residue together still determine the product, since the \(\mathbb{F}_2\)-linear map

\[
f \;\longmapsto\; \bigl(f \bmod M,\ (f_D, \ldots, f_{D+m_\infty-1})\bigr)
\]

on polynomials \(f = \sum_k f_k x^k\) of degree less than \(D + m_\infty\) is a bijection: a nonzero element of its kernel would be a multiple of \(M\), hence of degree at least \(D\), yet have vanishing top \(m_\infty\) coefficients, hence degree less than \(D\).

<!-- PDF page 36 -->

**Small VOLEs from Vector Commitments.** For every \(i \in [0..\tau)\), the modulus \(M_i(x)\) is associated with small-VOLE instance \(i\). These first \(\tau\) moduli are fixed to be the lexicographically smallest distinct irreducibles with \(\deg M_i = d_i\). Using the pseudorandom outputs of ConvertToVOLE for BAVC vector \(i\), we obtain shares of

\[
(\hat{u}_m \bmod M_i)(\hat{\varDelta} \bmod M_i) \bmod M_i.
\]

The \(d_i\)-bit mask and challenge strings used in small-VOLE instance \(i\) are interpreted as coefficient vectors in the quotient algebra \(\mathbb{F}_2[x]/(M_i(x))\).

This construction first leads to a problem when defining \(u \in \mathbb{F}_{2^\lambda}\), since the tree residues only determine \(u\) modulo \(M_{\mathrm{tree}}(x) := \prod_{i=0}^{\tau-1} M_i(x)\), which has degree \(\lambda - w_{\mathsf{grind}}\): they fix a unique representative \(\mathbf{u}_{\mathsf{low}} \in \mathbb{F}_2[x]\) of degree less than \(\lambda - w_{\mathsf{grind}}\). We cannot simply define \(u := \mathbf{u}_{\mathsf{low}}\), since the mask would then not have enough entropy to mask a field element in \(\mathbb{F}_{2^\lambda}\). Instead, to define the mask, the prover samples \(w_{\mathsf{grind}}\) additional secret bits \(\mathbf{u}_{\mathsf{hi}} \in \mathbb{F}_2^{w_{\mathsf{grind}}}\) and defines

\[
\hat{u}(x) := \mathbf{u}_{\mathsf{low}} + \mathsf{ToPoly}(\mathbf{u}_{\mathsf{hi}}; w_{\mathsf{grind}}) \cdot M_{\mathrm{tree}}(x), \text{ and } u := \hat{u}(x) \bmod P_\lambda(x) \in \mathbb{F}_{2^\lambda}.
\]

where \(\mathsf{ToPoly}(\mathbf{u}_{\mathsf{hi}}; w_{\mathsf{grind}})\) denotes the polynomial with coefficient vector \(\mathbf{u}_{\mathsf{hi}}\) (see Figure 3.4). Since division with remainder by \(M_{\mathrm{tree}}\) is a bijection

\[
\{f \in \mathbb{F}_2[x] \mid \deg(f) < \lambda\} \approxeq \{(f, g) \in (\mathbb{F}_2[x])^2 \mid \deg(f) < \lambda - w_{\mathsf{grind}} \wedge \deg(g) < w_{\mathsf{grind}}\}
\]

then if the residue bits and quotient bits are uniform and independent, then \(\bar{\mathbf{u}}_m\) is uniform in \(\mathbb{F}_{2^\lambda}\).

In the real protocol both \(\mathbf{u}_{\mathsf{low}}\) and \(\mathbf{u}_{\mathsf{hi}}\) are produced by domain-separated PRG calls, and their pseudorandomness is established by the security proof. The security proof does not require them to be separately committed — instead, the VOLE consistency check enforces consistency of the resulting correlations \(\bar{\mathbf{u}}_m \varDelta\) in \(\mathbb{F}_{2^\lambda}\).

Note that all the VOLEs modulo \(M_0, \ldots, M_{\tau-1}\) only commit to \(\mathbf{u}_{\mathsf{low}}\), so we have to take care of committing to \(\mathbf{u}_{\mathsf{hi}}\) in a different way. More importantly, we so far only generated shares that reconstruct \(\hat{u} \cdot \hat{\varDelta}\) of degree \(\lambda - w_{\mathsf{grind}} - 1\), so we are still missing the remaining degree \(\lambda - 1\) needed to represent the full multiplication modulo \(M\).

**Filling the degree gap.** Assume the remaining \(M_\tau, \ldots, M_{s-1}\) are of small degree and coprime, then we can write each multiplication \(\bmod\ M_j\) in terms of bit multiplications between \(\mathbb{F}_2\)-linear functions of tbe secret \(u\) and \(\varDelta\) (using fast bilinear multiplication algorithms that minimize the number of AND gates). We denote the total number of such multiplications as \(n_{\mathsf{mult}}\) and the linear functions as \(f_e, g_e\) for \(u, \varDelta\) respectively. Note that \(n_{\mathsf{mult}}\) depends on the whole modulus set \(M_0, \ldots, M_{s-1}\) together with \(m_\infty\), and hence on \((\lambda, \tau, w_{\mathsf{grind}})\) rather than on \(\lambda\) alone.

With this viewpoint, all we need is a way to get shares of \(f_e(u) g_e(\varDelta)\) for all \(e \in [0..n_{\mathsf{mult}})\) and then take a linear combination of them (along with the previously obtained shares of \(\hat{u}\hat{\varDelta} \bmod M_i\), for \(i \in [0..\tau)\)) to get the VOLE output — corresponding to the CRT lifting (and, when \(m_\infty > 0\), the interpolation at infinity). In the algorithms below, these linear maps \(f_e, g_e\) are the rows of the precomputed matrices \(\mathbf{F}\) and \(\mathbf{G}\).)

To compute shares of the bit \(f_e(u) g_e(\varDelta)\), we use an idea inspired by free-XOR garbling [KS08]/IKNP OT extension [IKNP03]. First, we want to obtain an \(\mathbb{F}_2\) subfield-VOLE with the roles reversed, where \(g_e(\varDelta)\) is the secret bit held by the verifier, authenticated under a secret key of the signer. It turns out that this can be obtained without any additional GGM trees by taking the first \(\lambda\) witness VOLE rows \((\mathbf{V}_0, \ldots, \mathbf{V}_{\tau-1})\). For ordinary FAEST, these rows correspond to additive shares of products of the secret cipher key with \(\varDelta\), while for FAEST-EM, they correspond to the secret input block and \(\varDelta\).

<!-- PDF page 37 -->

Concretely, these witness VOLEs give additive shares of \(u'_i \cdot \varDelta\) where \(u'_i\) is used to mask the \(i\)-th bit of the AES key. By “transposing” these VOLEs, we can consider the additive shares of the matrix \(u'_1 \cdot \varDelta, \ldots, u'_\lambda \cdot \varDelta\), whose \(i\)th row we write as \(u' \cdot \varDelta\). As the sharing operation is XOR, the parties can thus obtain shares of \(\varDelta_i \cdot u'\), where \(u' \in \mathbb{F}_2^{\lambda}\) and \(\varDelta_i \in \{0,1\}\); these can in turn be used to obtain shares of \(g_e(\varDelta) \cdot u'\) for *any* linear function \(g_e\).

To see this, note that the prover can compute two strings \(A, A + u'\) while the verifier learns \(A + g_e(\varDelta) \cdot u'\). Consider, for the sake of simplicity, a hash function \(H\) with output in \(\{0,1\}\). Then hashing the two strings \(A, A + u'\) and setting the random bit \(r = H(A) \oplus H(A + u')\), we see that if the verifier computes \(H(A + g_e(\varDelta) \cdot u')\) then

\[
H(A) \oplus H(A + g_e(\varDelta) \cdot u') = r \cdot g_e(\varDelta)
\]

The signer then turns these into shares of \(g_e(\varDelta) \cdot f_e(u)\) by sending a 1-bit correction \(r \oplus f_e(u)\). We denote the matrix of correction bits as \(\mathbf{c}_{\mathsf{mult}}\). To simplify parsing, each row of \(\mathbf{c}_{\mathsf{mult}}\) is zero-padded to an exact multiple of bytes, and the padded version used in the signature output.

**Consistency Check.** The verifier computes each value \(\gamma_e = g_e(\varDelta) = \mathbf{G}[e] \cdot \varDelta'\) directly from the challenge, so the signer cannot choose the \(g_e(\varDelta)\) values. The possible malicious behavior is that the signer sends correction bits \(\mathbf{c}_{\mathsf{mult}}[m, e]\) that are inconsistent with the claimed value \(f_e(\bar{\mathbf{u}}_m)\). The VOLE consistency check must therefore establish that all correlations share a consistent field-VOLE relation. We use a four-output \(\mathbb{F}_{2^\lambda}\)-linear consistency hash, analyzed in Section 10.6. The first \(d_{\mathsf{zk}} - 1\) CRT-generated field-mask correlations are used to establish correctness of the QuickSilver proof of the witness relations, while the final 4 correlations hide the four outputs of the VOLE consistency hash.

### 6.2 Precomputed CRT Tables

To avoid having to implement the necessary arithmetic, we provide precomputed tables to store the necessary matrices and polynomials for computing (shares of) the bilinear product \(u \cdot \varDelta \in \mathbb{F}_{2^\lambda}\) for each parameter set. The algorithms in this section are specified assuming access to these tables, which are given in the `tables` folder of each reference implementation. In Appendix B, we explain how the tables can be reproduced and verified, and how an implementation may avoid them and implement the underlying arithmetic directly, if preferred.

- \(\mathbf{F} \in \mathbb{F}_2^{n_{\mathsf{mult}} \times \lambda}\): linear map applied to the coefficient vector of a field mask. For \(z \in \mathbb{F}_{2^\lambda}\), row \(e\) defines \(f_e(z) := \langle \mathbf{F}[e], \mathsf{ToBits}(z; \lambda) \rangle \in \mathbb{F}_2\).
- \(\mathbf{G} \in \mathbb{F}_2^{n_{\mathsf{mult}} \times (\lambda - w_{\mathsf{grind}})}\): linear map applied to the bits of the residues of \(\varDelta\); row \(e\) is the map \(g_e\), so that \(g_e(\varDelta) = \mathbf{G}[e] \cdot \varDelta'\)
- \(\mathbf{W}_{\mathrm{tree}} \in \mathbb{F}_2^{\lambda \times (\lambda - w_{\mathsf{grind}})}\): linear map applied to the \(\hat{u}_i \cdot \hat{\varDelta}_i\) products from the GGM trees
- \(\mathbf{W}_{\mathrm{gate}} \in \mathbb{F}_2^{\lambda \times n_{\mathsf{mult}}}\): linear map applied to the output of the \(n_{\mathsf{mult}}\) AND gates
- \(\mathbf{W}_{\mathrm{crt}} \in \mathbb{F}_2^{\lambda \times (\lambda - w_{\mathsf{grind}})}\): CRT map lifting \(\lambda - w_{\mathsf{grind}}\) tree residue bits into the corresponding element of \(\mathbb{F}_{2^\lambda}\) of degree less than \(\lambda - w_{\mathsf{grind}}\). Used to lift \(\varDelta'\) to \(\varDelta\), to assemble the mask values from their residues, and to lift the rows of \(\mathbf{V}, \mathbf{Q}\) to field elements.
- Pairwise-coprime polynomial moduli \(M_0, \ldots, M_{\tau-1}\) used for the small-VOLE instances, such that each \(M_i \in \mathbb{F}_2[X]\) is irreducible of degree \(d_i\) and is represented as a coefficient vector in \(\mathbb{F}_2^{d_i+1}\).
- Modulus \(M_{\mathrm{tree}}(x) = \prod_{i=0}^{\tau-1} M_i(x)\), of degree \(\sum d_i = \lambda - w_{\mathsf{grind}}\). Represented as a coefficient vector in \(\mathbb{F}_2^{\lambda - w_{\mathsf{grind}} + 1}\).

<!-- PDF page 38 -->

These parameters satisfy the following properties:

1. *(CRT map)* For every column vector \(\varDelta' \in \mathbb{F}_2^{\lambda - w_{\mathsf{grind}}}\), let \(\varDelta_{\mathsf{bin}} := \mathbf{W}_{\mathrm{crt}} \cdot \varDelta' \in \mathbb{F}_2^{\lambda}\). Then

    \[
    \mathsf{ToBits}\bigl(\mathsf{ToPoly}(\varDelta_{\mathsf{bin}}; \lambda) \bmod M_i(x); d_i\bigr) = \varDelta'[\mathsf{start}_i..\mathsf{start}_i + d_i) \tag{2}
    \]

    for every \(i \in [0..\tau)\), where \(\mathsf{start}_i := \sum_{j=0}^{i-1} d_j\).

2. *(\(\mathbb{F}_{2^\lambda}\) multiplication)* For every \(\bar{\mathbf{u}}_m \in \mathbb{F}_{2^\lambda}\) and \(\varDelta' \in \mathbb{F}_2^{\lambda - w_{\mathsf{grind}}}\), let \(\varDelta := \mathsf{ToField}(\mathbf{W}_{\mathrm{crt}} \cdot \varDelta', \lambda) \in \mathbb{F}_{2^\lambda}\). Then

    \[
    \mathsf{ToBits}(\bar{\mathbf{u}}_m \cdot \varDelta; \lambda) = \mathbf{W}_{\mathrm{tree}} \cdot \mathsf{res}_\tau(\bar{\mathbf{u}}_m, \varDelta) \oplus \mathbf{W}_{\mathrm{gate}} \cdot \bigl(\bigl(\mathbf{F} \cdot \mathsf{ToBits}(\bar{\mathbf{u}}_m; \lambda)\bigr) * \bigl(\mathbf{G} \cdot \varDelta'\bigr)\bigr). \tag{3}
    \]

    Here,

    \[
    \mathsf{res}_\tau(\bar{\mathbf{u}}_m, \varDelta) := \Bigl(\mathsf{ToBits}(\hat{u}_m \hat{\varDelta} \bmod M_0(x); d_0) \parallel \cdots \parallel \mathsf{ToBits}(\hat{u}_m \hat{\varDelta} \bmod M_{\tau-1}(x); d_{\tau-1})\Bigr)^{\top},
    \]

    where \(\hat{u}_m\) and \(\hat{\varDelta}\) are the polynomial representatives of \(\bar{\mathbf{u}}_m\) and \(\varDelta\), and \(*\) denotes component-wise AND.

To confirm correctness of the tables, these properties can be easily verified by testing on basis vectors, as detailed in Appendix B.6.

### 6.3 VOLECommit and VOLEReconstruct Algorithms

We present these algorithms — for committing to and reconstructing both the witness bits and the mask values — in Figure 6.2 and Figure 6.3.

**Matrix Layout.** The VOLE output by ConvertToVOLE, stored in the signer vectors \(\mathbf{u}_i\), signer matrices \(\mathbf{V}_i\), and verifier matrices \(\mathbf{Q}_i\), has length \(\hat{\ell} = \ell + n_{\mathsf{mask}} d_0\), organised as shown in Figure 6.1. Rows \([0..\ell)\) are the *witness rows*, used to commit to the extended witness; as before, the \(\tau\) small-VOLE instances are corrected to agree with the same secret \(\mathbf{u}\) on these rows, via the correction vectors \(\mathbf{c}_i\). The remaining *mask rows* form \(n_{\mathsf{mask}}\) blocks of \(d_0\) rows each, the \(m\)-th block defining the mask \(\bar{\mathbf{u}}_m\). Within a block, small-VOLE instance \(i\) uses its first \(d_i \le d_0\) rows, whose output defines the bits of \(\bar{\mathbf{u}}_m \bmod M_i\); the remaining \(d_0 - d_i\) rows of the shorter small-VOLE instances are unused. When \(\tau_1 = 0\), every instance has \(d_i = d_0\) and the block is exactly full. This allows the parties to obtain shares of \(\bar{\mathbf{u}}_m \cdot \varDelta \bmod M_i\). The full field element \(\bar{\mathbf{u}}_m \in \mathbb{F}_{2^\lambda}\) is recovered by CRT interpolation, with the addition of the quotient term whose coefficient vector is \(\mathbf{u}_{\mathsf{hi}}^{(m)}\).

In the figures, \(\mathbf{V}[j]\) is the \(j\)-th row of a matrix, \(\mathbf{V}\vert_{[a..b)}\) the restriction of a matrix to rows \([a..b)\), and \([\boldsymbol{a}_0 \cdots \boldsymbol{a}_{n-1}]\) the matrix with the given columns. We identify a bit-string in \(\{0,1\}^n\) with the corresponding vector in \(\mathbb{F}_2^n\).

**VOLECommit.** The algorithm proceeds in four steps. (1) As before, it runs \(\mathsf{BAVC}.\mathsf{Commit}\) and converts each tree into a small VOLE of length \(\hat{\ell}\) via ConvertToVOLE; the witness rows are corrected to the secret \(\mathbf{u} := \boldsymbol{u}_0[0..\ell)\) via \(\mathbf{c}_i\). (2) It then samples the upper mask bits \(\mathbf{u}_{\mathsf{hi}}^{(0)}, \ldots, \mathbf{u}_{\mathsf{hi}}^{(n_{\mathsf{mask}}-1)}\) from \(n_{\mathsf{mask}} \cdot w_{\mathsf{grind}}\) congiguous bits output by PRG. It then reads the residue bits \(\mathbf{u}_{\mathsf{low}}^{(m)}\) from the relevant part of each tree’s slice of the mask window and assembles these into the mask value \(\bar{\mathbf{u}}_m\); the signer’s \(v\)-shares \(\tilde{\mathbf{r}}_{m,i}\) of the products modulo \(M_i\) are extracted similarly from the \(\mathbf{V}\) matrix (with the CRT step postponed until later). (3) Using the free-XOR wire labels \(\mathbf{a}_j\), taken from the first \(\lambda\) rows of the \(\mathbf{V}\) matrix, we then define for each gate \(e\) the two candidate labels \(L_e^0, L_e^1\) that authenticate the bit

<!-- PDF page 39 -->

**Fig. 6.1:** Structure of the CRT-encoded mask shares stored in the VOLE matrices \(\mathbf{V}_i\) and \(\mathbf{Q}_i\)

> **[Figure description]** The figure (printed above the caption) has a tall column on the left, an enlarged block on the right, and a box below the enlarged block.
>
> Left column, titled “matrices \(\mathbf{V}_i, \mathbf{Q}_i\)”. A brace along its whole height on the left side is labelled (rotated) “\(\hat{\ell} = \ell + n_{\mathsf{mask}} d_0\) rows”. Its cells, from top to bottom:
>
> | Order | Label | Shading |
> | --- | --- | --- |
> | 1 (tallest) | witness rows \([0, \ell)\) | grey |
> | 2 | blk 0 | light blue |
> | 3 | \(\vdots\) | white |
> | 4 | blk \(m\) | darker blue, thick black border |
> | 5 | \(\vdots\) | white |
> | 6 (bottom) | blk \(n_{\mathsf{mask}}{-}1\) | light blue |
>
> Two dashed grey lines expand “blk \(m\)” into the right block: one from the top right corner of “blk \(m\)” to the top left corner of the right block, one from the bottom right corner of “blk \(m\)” to the bottom left corner of the right block.
>
> Right block, titled “mask block \(m\): shares of \(\tau\) CRT products”, with a thick black border, divided into four vertical columns (with very faint dotted horizontal row lines). A brace on its right side spanning its full height is labelled “\(d_0 = \max_i d_i\) rows”. Columns from left to right:
>
> | Column header | Content of blue area | Bottom strip |
> | --- | --- | --- |
> | tree 0 | \(\bar{\mathbf{u}}_m \cdot \varDelta\) \(\mathrm{mod} M_0\) | blue (full height used) |
> | tree 1 | \(\bar{\mathbf{u}}_m \cdot \varDelta\) \(\mathrm{mod} M_1\) | blue (full height used) |
> | \(\cdots\) | \(\cdots\) | grey, unused |
> | tree \(\tau - 1\) | \(\bar{\mathbf{u}}_m \cdot \varDelta\) \(\mathrm{mod} M_{\tau-1}\) | grey, unused |
>
> The grey bottom strip spans the last two columns and carries the single italic label “unused (\(d_i < d_0\))”.
>
> A grey arrow points downward from the bottom of the right block (at the boundary between the “tree 1” and “\(\cdots\)” columns) to an orange box containing three lines:
>
> 1. \(\mathbf{u}_{\mathsf{low}}^{(m)} := (\bar{\mathbf{u}}_m \bmod M_0 \parallel \ldots \parallel \bar{\mathbf{u}}_m \bmod M_{\tau-1})^{\top}\)
> 2. \(\mathbf{u}_{\mathsf{hi}}^{(m)} \leftarrow \{0,1\}^{w_{\mathsf{grind}}}\)
> 3. \(\Rightarrow \bar{\mathbf{u}}_m = \mathsf{CRT}(\mathbf{u}_{\mathsf{low}}^{(m)}, \{M_i\}_i) + M_{\mathrm{tree}}(x) \cdot \mathsf{ToPoly}(\mathbf{u}_{\mathsf{hi}}^{(m)}; w_{\mathsf{grind}})\)

\(\gamma_e = \mathbf{G}[e] \cdot \varDelta'\), and hash these with \(\mathsf{H}_5\) to derive the gate correction bit \(\mathbf{c}_{\mathsf{mult}}[m, e]\) that derandomizes the resulting \(\mathbb{F}_2\)-VOLE to the gate value \(\mathbf{F}[e] \cdot \bar{\mathbf{u}}_m\). (4) Finally, it recombines the tree and gate \(v\)-shares into \(\bar{\mathbf{v}}_m\) via \(\mathbf{W}_{\mathrm{tree}}, \mathbf{W}_{\mathrm{gate}}\), and applies the CRT lift \(\mathbf{W}_{\mathrm{crt}}\) row-wise to the common part of \(\mathbf{V}\), so that the output VOLE relations hold directly over \(\mathbb{F}_{2^\lambda}\).

**VOLEReconstruct.** The verifier mirrors these steps with its \(q\)-shares: after \(\mathsf{DecodeAllChall}_{\mathsf{3}}\) and \(\mathsf{BAVC}.\mathsf{Reconstruct}\), it runs ConvertToVOLE and corrects the witness rows as before. It then assembles its shares \(\tilde{\mathbf{r}}'_{m,i}\) of the small-VOLE products from the mask rows, recomputes each gate’s wire label from the (corrected) columns \(\mathbf{a}'_j\) of \(\mathbf{Q}\), obtaining the label \(L_e^{\gamma_e}\) for \(\gamma_e = \mathbf{G}[e] \cdot \varDelta'\), and obtains its gate shares by hashing and applying the corrections \(\mathbf{c}_{\mathsf{mult}}\). Finally, the verifier applies the maps \(\mathbf{W}_{\mathrm{tree}}, \mathbf{W}_{\mathrm{gate}}\) to get the mask shares and then the CRT map to the witness rows of \(\mathbf{Q}\) to get the witness product shares.

**Correctness of the CRT-based VOLE commitment.**

**Proposition 6.1.** Let

\[
\begin{aligned}
\begin{pmatrix} \mathsf{com}, \mathsf{decom}, (\mathbf{c}_i)_{i \in [1..\tau)}, \mathbf{c}_{\mathsf{mult}}, \\ \mathbf{u}, \mathbf{V}, (\bar{\mathbf{u}}_m, \bar{\mathbf{v}}_m)_{m \in [0..n_{\mathsf{mask}})} \end{pmatrix} &\leftarrow \mathsf{FAEST}.\mathsf{VOLECommit}(r, \mathsf{iv}, \hat{\ell}; \mathtt{param}, \mathtt{param}_{\mathsf{VOLE}}), \\
I = (\varDelta_0, \ldots, \varDelta_{\tau-1}) &\leftarrow \mathsf{DecodeAllChall}_{\mathsf{3}}(\mathsf{chall}_3; \mathtt{param}),
\end{aligned}
\]

for \(\mathsf{chall}_3 \in \{0,1\}^{\lambda}\) and \(\hat{\ell} = \ell + n_{\mathsf{mask}} \cdot d_0\) and suppose that

\[
\mathsf{decom}_I \leftarrow \mathsf{BAVC}.\mathsf{Open}(\mathsf{decom}, I; \mathtt{param}, \mathtt{param}_{\mathsf{VOLE}}) \text{ with } \mathsf{decom}_I \ne \bot.
\]

If

\[
\begin{aligned}
&(\mathsf{com}', \mathbf{Q}, (\bar{\mathbf{q}}_m)_{m \in [0..n_{\mathsf{mask}})}, \varDelta) \leftarrow \\
&\qquad \mathsf{FAEST}.\mathsf{VOLEReconstruct}(\mathsf{chall}_3, \mathsf{decom}_I, (\mathbf{c}_i)_{i \in [1..\tau)}, \mathbf{c}_{\mathsf{mult}}, \mathsf{iv}, \hat{\ell}; \mathtt{param}, \mathtt{param}_{\mathsf{VOLE}})
\end{aligned}
\]

then \(\mathsf{com}' = \mathsf{com}\) and

\[
\mathbf{Q}[j] = \mathbf{V}[j] + \mathbf{u}[j] \cdot \varDelta \qquad \text{for every } j \in [0..\ell),
\]

and

\[
\bar{\mathbf{q}}_m = \bar{\mathbf{v}}_m + \bar{\mathbf{u}}_m \cdot \varDelta \qquad \text{for every } m \in [0..n_{\mathsf{mask}}).
\]

<!-- PDF page 40 -->

\(\mathsf{FAEST}.\mathsf{VOLECommit}(r, \mathsf{iv}, \hat{\ell}; \mathtt{param}, \mathtt{param}_{\mathsf{VOLE}})\)

**Input:** \(r \in \{0,1\}^{\lambda},\ \mathsf{iv} \in \{0,1\}^{128}\) \
**Output:** \(\mathsf{com} \in \{0,1\}^{2\lambda},\ \mathsf{decom} \in \{0,1\}^{(2L-1)\lambda + n_{\mathsf{leafcom}} \lambda L},\ (\mathbf{c}_i)_{i \in [1..\tau)} \in (\{0,1\}^{\ell})^{\tau-1}, \mathbf{c}_{\mathsf{mult}} \in \{0,1\}^{n_{\mathsf{mask}} \times \bar{n}_{\mathsf{mult}}},\) \
&emsp;&emsp; \(\mathbf{u} \in \{0,1\}^{\ell}, \mathbf{V} \in \mathbb{F}_{2^\lambda}^{\ell}, (\bar{\mathbf{u}}_m, \bar{\mathbf{v}}_m)_{m \in [0..n_{\mathsf{mask}})} \in (\mathbb{F}_{2^\lambda} \times \mathbb{F}_{2^\lambda})^{n_{\mathsf{mask}}}\) \
// Small VOLEs from the GGM trees, as before (recall \(\hat{\ell} = \ell + n_{\mathsf{mask}} d_0\)) \
1: \((\mathsf{com}, \mathsf{decom}, (\mathsf{sd}_{i,0}, \ldots, \mathsf{sd}_{i,N_i-1})_{i \in [0..\tau)}) \leftarrow \mathsf{BAVC}.\mathsf{Commit}(r, \mathsf{iv}; \mathtt{param}, \mathtt{param}_{\mathsf{VOLE}})\) \
2: **for** \(i \in [0..\tau)\) **do** \
3: &emsp; \((\boldsymbol{u}_i, \mathbf{v}_{i,0}, \ldots, \mathbf{v}_{i,d_i-1}) := \mathsf{ConvertToVOLE}(\mathsf{sd}_{i,0}, \ldots, \mathsf{sd}_{i,N_i-1}, \mathsf{iv}, i + 2^{31}; \hat{\ell}) \in (\mathbb{F}_2^{\hat{\ell}})^{1+d_i}\) \
4: &emsp; \(\mathbf{V}_i := [\mathbf{v}_{i,0} \cdots \mathbf{v}_{i,d_i-1}] \in \mathbb{F}_2^{\hat{\ell} \times d_i}\) &emsp; // stored in column major representation \
5: // Correct the witness rows of all trees to the secret \(\mathbf{u}\) \
6: \(\mathbf{u} := \boldsymbol{u}_0[0..\ell) \in \mathbb{F}_2^{\ell}\) \
7: **for** \(i \in [1..\tau)\) **do** \
8: &emsp; \(\mathbf{c}_i := \mathbf{u} \oplus \boldsymbol{u}_i[0..\ell) \in \mathbb{F}_2^{\ell}\) \
9: // Derive mask values and first \(\tau\) product shares; each \(\mathbf{u}_{\mathsf{hi}}^{(m)} \in \mathbb{F}_2^{w_{\mathsf{grind}}}\) \
10 : \((\mathbf{u}_{\mathsf{hi}}^{(0)}, \ldots, \mathbf{u}_{\mathsf{hi}}^{(n_{\mathsf{mask}}-1)}) := \mathsf{PRG}(r, \mathsf{iv}, 2^{31} - 1; n_{\mathsf{mask}} \cdot w_{\mathsf{grind}}) \in \mathbb{F}_2^{n_{\mathsf{mask}} \cdot w_{\mathsf{grind}}}\) &emsp; // mask top bits \
11 : **for** \(m \in [0..n_{\mathsf{mask}})\) **do** \
12 : &emsp; \(\ell_m := \ell + m \cdot d_0\) \
13 : &emsp; \(\mathbf{u}_{\mathsf{low}}^{(m)} := \bigl(\boldsymbol{u}_0[\ell_m..\ell_m + d_0) \parallel \boldsymbol{u}_1[\ell_m..\ell_m + d_1) \parallel \cdots \parallel \boldsymbol{u}_{\tau-1}[\ell_m..\ell_m + d_{\tau-1})\bigr)^{\top} \in \mathbb{F}_2^{\lambda - w_{\mathsf{grind}}}\) \
14 : &emsp; \(\bar{\mathbf{u}}_m := \mathsf{ToField}\Bigl(\mathbf{W}_{\mathrm{crt}} \cdot \mathbf{u}_{\mathsf{low}}^{(m)} \oplus \mathsf{ToBits}\bigl(M_{\mathrm{tree}}(x) \cdot \mathsf{ToPoly}(\mathbf{u}_{\mathsf{hi}}^{(m)}; w_{\mathsf{grind}}); \lambda\bigr), \lambda\Bigr) \in \mathbb{F}_{2^\lambda}\) \
15 : &emsp; **for** \(i \in [0..\tau)\) **do** &emsp; // \(v\)-shares of the products \(\bar{u}_m \cdot \hat{\varDelta}_i \bmod M_i\) \
16 : &emsp;&emsp; // Each row \(\mathbf{V}_i[\ell_m + t]\) authenticates one coeff. of \(\bar{u}_m \bmod M_i\) \
17 : &emsp;&emsp; \(\tilde{\mathbf{r}}_{m,i} := \mathsf{ToBits}\Bigl(\sum_{t=0}^{d_i-1} x^t \cdot \mathsf{ToPoly}\bigl(\mathbf{V}_i[\ell_m + t]; d_i\bigr) \bmod M_i(x); d_i\Bigr) \in \mathbb{F}_2^{d_i}\) \
18 : // Free-XOR wire labels: columns of the first \(\lambda\) rows of \(\mathbf{V}\) \
19 : \((\mathbf{a}_0, \cdots, \mathbf{a}_{\lambda - w_{\mathsf{grind}} - 1}) := [\mathbf{V}_0 \cdots \mathbf{V}_{\tau-1}]\vert_{[0..\lambda)} \in (\mathbb{F}_2^{\lambda})^{\lambda - w_{\mathsf{grind}}}\) &emsp; // \(\mathbf{a}_j\): label for bit \(j\) of \(\varDelta'\) \
20 : // Define the gate labels and hash them to mask the AND gates \
21 : **for** \(e \in [0..n_{\mathsf{mult}})\) **do** \
22 : &emsp; \(L_e^0 := \bigoplus_{j \,:\, \mathbf{G}[e][j]=1} \mathbf{a}_j \in \mathbb{F}_2^{\lambda}, \quad L_e^1 := L_e^0 \oplus \mathbf{u}[0..\lambda) \in \mathbb{F}_2^{\lambda}\) \
23 : &emsp; \(\boldsymbol{h}_e^0 := \mathsf{H}_5(\mathsf{iv}, e, L_e^0) \in \mathbb{F}_2^{n_{\mathsf{mask}}}, \quad \boldsymbol{h}_e^1 := \mathsf{H}_5(\mathsf{iv}, e, L_e^1) \in \mathbb{F}_2^{n_{\mathsf{mask}}}\) \
24 : &emsp; **for** \(m \in [0..n_{\mathsf{mask}})\) **do** &emsp; // gate \(v\)-shares, and correction bits for the values \(f_e(\bar{\mathbf{u}}_m)\) \
25 : &emsp;&emsp; \(\tilde{v}_{m,e} := \boldsymbol{h}_e^0[m] \in \mathbb{F}_2\) \
26 : &emsp;&emsp; \(\mathbf{c}_{\mathsf{mult}}[m, e] := \tilde{v}_{m,e} \oplus \boldsymbol{h}_e^1[m] \oplus f_e(\bar{\mathbf{u}}_m) \in \mathbb{F}_2\) \
27 : \(\mathbf{c}_{\mathsf{mult}}[m, e] := 0\), **for** \(m \in [0..n_{\mathsf{mask}})\), \(e \in [n_{\mathsf{mult}}..\bar{n}_{\mathsf{mult}})\) &emsp; // Zero-pad to \(\lceil n_{\mathsf{mult}}/8 \rceil\) bytes \
28 : // Recombine the \(v\)-shares of \(\bar{u}_m \cdot \varDelta\) \
29 : **for** \(m \in [0..n_{\mathsf{mask}})\) **do** \
30 : &emsp; \(\bar{\mathbf{v}}_m := \mathsf{ToField}\Bigl(\mathbf{W}_{\mathrm{tree}} \cdot (\tilde{\mathbf{r}}_{m,0} \Vert \cdots \Vert \tilde{\mathbf{r}}_{m,\tau-1})^{\top} \oplus \mathbf{W}_{\mathrm{gate}} \cdot (\tilde{v}_{m,0}, \ldots, \tilde{v}_{m,n_{\mathsf{mult}}-1})^{\top}, \lambda\Bigr) \in \mathbb{F}_{2^\lambda}\) \
31 : \(\mathbf{V}_{\mathsf{bin}} := \bigl([\mathbf{V}_0 \cdots \mathbf{V}_{\tau-1}]\vert_{[0..\ell)}\bigr) \cdot \mathbf{W}_{\mathrm{crt}}^{\top} \in \mathbb{F}_2^{\ell \times \lambda}\) &emsp; // row-wise CRT lift \
32 : \(\mathbf{V} := \bigl(\mathsf{ToField}(\mathbf{V}_{\mathsf{bin}}[j], \lambda)\bigr)_{j \in [0..\ell)} \in \mathbb{F}_{2^\lambda}^{\ell}\) \
33 : **return** \((\mathsf{com}, \mathsf{decom}, \mathbf{c}_1, \ldots, \mathbf{c}_{\tau-1}, \mathbf{c}_{\mathsf{mult}}, \mathbf{u}, \mathbf{V}, (\bar{\mathbf{u}}_m, \bar{\mathbf{v}}_m)_{m \in [0..n_{\mathsf{mask}})})\)

**Fig. 6.2:** FAEST VOLE commitments with CRT-based masks

<!-- PDF page 41 -->

\(\mathsf{FAEST}.\mathsf{VOLEReconstruct}(\mathsf{chall}_3, \mathsf{decom}_I, \mathbf{c}_1, \ldots, \mathbf{c}_{\tau-1}, \mathbf{c}_{\mathsf{mult}}, \mathsf{iv}; \mathtt{param}, \mathtt{param}_{\mathsf{VOLE}})\)

**Input:** \(\mathsf{chall}_3 \in \{0,1\}^\lambda, \mathsf{decom}_I \in \{0,1\}^{n_{\mathsf{leafcom}}\lambda\tau + T_{\mathsf{open}}\lambda}, \mathbf{c}_i \in \{0,1\}^\ell, \mathbf{c}_{\mathsf{mult}} \in \{0,1\}^{n_{\mathsf{mask}} \times \bar{n}_{\mathsf{mult}}}, \mathsf{iv} \in \{0,1\}^{128}\) \
**Output:** \(\mathsf{com} \in \{0,1\}^{2\lambda}, \mathbf{Q} \in \mathbb{F}_{2^\lambda}^{\ell}, (\bar{\mathbf{q}}_m)_{m \in [0..n_{\mathsf{mask}})} \in \mathbb{F}_{2^\lambda}^{n_{\mathsf{mask}}}, \varDelta \in \mathbb{F}_{2^\lambda}\) or \(\bot\)

1: \(I = (\varDelta_0, \ldots, \varDelta_{\tau-1}) \leftarrow \mathsf{DecodeAllChall}_{\mathsf{3}}(\mathsf{chall}_3; \mathtt{param}) \in \bigl([0..N_0) \times \cdots \times [0..N_{\tau-1})\bigr) \cup \{\bot\}\) \
2: **if** \(I = \bot\) **then** **return** \(\bot\) \
3: \(\mathsf{rec} \leftarrow \mathsf{BAVC}.\mathsf{Reconstruct}(\mathsf{decom}_I, I, \mathsf{iv}; \mathtt{param}, \mathtt{param}_{\mathsf{VOLE}})\) \
4: **if** \(\mathsf{rec} = \bot\) **then** **return** \(\bot\) \
5: \(\Bigl(\mathsf{com}, \bigl((\mathsf{sd}_{i,j})_{j \in [0..N_i) \setminus \{\varDelta_i\}}\bigr)_{i \in [0..\tau)}\Bigr) \leftarrow \mathsf{rec}\) \
6: **for** \(i \in [0..\tau)\) **do** \
7: &emsp; **for** \(j \in [1..N_i)\) **do** \(\mathsf{sd}'_{i,j} \leftarrow \mathsf{sd}_{i,j \oplus \varDelta_i}\) &emsp; // XOR \(j\) and \(\varDelta_i\) as bit-strings \
8: &emsp; \((\cdot\,, \mathbf{q}_{i,0}, \ldots, \mathbf{q}_{i,d_i-1}) := \mathsf{ConvertToVOLE}(\bot, \mathsf{sd}'_{i,1}, \ldots, \mathsf{sd}'_{i,N_i-1}, \mathsf{iv}, i + 2^{31}; \hat{\ell}) \in (\mathbb{F}_2^{\hat{\ell}})^{d_i+1}\) \
9: &emsp; \((\delta_{i,0}, \ldots, \delta_{i,d_i-1}) \leftarrow \mathsf{BitDec}(\varDelta_i, d_i) \in \mathbb{F}_2^{d_i}\) \
10: &emsp; \(\mathbf{Q}_i := [\mathbf{q}_{i,0} \cdots \mathbf{q}_{i,d_i-1}] \in \mathbb{F}_2^{\hat{\ell} \times d_i}\) &emsp; // stored in column major representation \
11: // Correct the witness rows; mask rows receive no correction \
12: &emsp; **if** \(i \ge 1\) **then** \(\mathbf{Q}_i \vert_{[0..\ell)} \leftarrow \mathbf{Q}_i \vert_{[0..\ell)} \oplus [\delta_{i,0} \cdot \mathbf{c}_i \cdots \delta_{i,d_i-1} \cdot \mathbf{c}_i]\) \
13: \(\varDelta' := (\delta_{0,0}, \ldots, \delta_{0,d_0-1},\, \ldots,\, \delta_{\tau-1,0}, \ldots, \delta_{\tau-1,d_{\tau-1}-1})^\top \in \mathbb{F}_2^{\lambda - w_{\mathsf{grind}}}\) \
14: \(\varDelta := \mathsf{ToField}(\mathbf{W}_{\mathrm{crt}} \cdot \varDelta', \lambda) \in \mathbb{F}_{2^\lambda}\) \
15: // \(q\)-shares of the first \(\tau\) small products, from the mask rows \
16: **for** \(m \in [0..n_{\mathsf{mask}})\) **do** \
17: &emsp; \(\ell_m := \ell + m \cdot d_0\) \
18: &emsp; **for** \(i \in [0..\tau)\) **do** &emsp; // \(q\)-shares of the products \(\bar{u}_m \cdot \hat{\varDelta}_i\) mod \(M_i\) \
19: &emsp;&emsp; \(\tilde{\mathbf{r}}'_{m,i} := \mathsf{ToBits}\Bigl(\sum_{t=0}^{d_i-1} x^t \cdot \mathsf{ToPoly}\bigl(\mathbf{Q}_i[\ell_m + t]; d_i\bigr) \bmod M_i(x); d_i\Bigr) \in \mathbb{F}_2^{d_i}\) \
20: // Free-XOR wire labels: columns of the first \(\lambda\) rows of \(\mathbf{Q}\) \
21: \((\mathbf{a}'_0, \cdots, \mathbf{a}'_{\lambda - w_{\mathsf{grind}}-1}) := [\mathbf{Q}_0 \cdots \mathbf{Q}_{\tau-1}] \vert_{[0..\lambda)} \in (\mathbb{F}_2^{\lambda})^{\lambda - w_{\mathsf{grind}}}\) &emsp; // \(\mathbf{a}'_j = \mathbf{a}_j \oplus \varDelta'[j] \cdot \mathbf{u}[0..\lambda)\) \
22: // Recompute the gate labels and hash them to get the gate \(q\)-shares \
23: **for** \(e \in [0..n_{\mathsf{mult}})\) **do** \
24: &emsp; \(\gamma_e := \mathbf{G}[e] \cdot \varDelta' \in \mathbb{F}_2, \quad L'_e := \bigoplus_{j \,:\, \mathbf{G}[e][j]=1} \mathbf{a}'_j \in \mathbb{F}_2^{\lambda}\) &emsp; // \(L'_e = L_e^{\gamma_e}\) \
25: &emsp; \(\boldsymbol{h}_e := \mathsf{H}_5(\mathsf{iv}, e, L'_e) \in \mathbb{F}_2^{n_{\mathsf{mask}}}\) \
26: &emsp; **for** \(m \in [0..n_{\mathsf{mask}})\) **do** \
27: &emsp;&emsp; \(\tilde{q}_{m,e} := \boldsymbol{h}_e[m] \oplus \gamma_e \cdot \mathbf{c}_{\mathsf{mult}}[m, e] \in \mathbb{F}_2\) \
28: // Recombine the \(q\)-shares of \(\bar{u}_m \cdot \varDelta\) \
29: **for** \(m \in [0..n_{\mathsf{mask}})\) **do** \
30: &emsp; \(\bar{\mathbf{q}}_m := \mathsf{ToField}\Bigl(\mathbf{W}_{\mathrm{tree}} \cdot (\tilde{\mathbf{r}}'_{m,0} \Vert \cdots \Vert \tilde{\mathbf{r}}'_{m,\tau-1})^\top \oplus \mathbf{W}_{\mathrm{gate}} \cdot (\tilde{q}_{m,0}, \ldots, \tilde{q}_{m,n_{\mathsf{mult}}-1})^\top, \lambda\Bigr) \in \mathbb{F}_{2^\lambda}\) \
31: \(\mathbf{Q}_{\mathsf{bin}} := \bigl([\mathbf{Q}_0 \cdots \mathbf{Q}_{\tau-1}] \vert_{[0..\ell)}\bigr) \cdot \mathbf{W}_{\mathrm{crt}}^\top \in \mathbb{F}_2^{\ell \times \lambda}\) &emsp; // row-wise CRT lift \
32: \(\mathbf{Q} := \bigl(\mathsf{ToField}(\mathbf{Q}_{\mathsf{bin}}[j], \lambda)\bigr)_{j \in [0..\ell)} \in \mathbb{F}_{2^\lambda}^{\ell}\) \
33: **return** \((\mathsf{com}, \mathbf{Q}, (\bar{\mathbf{q}}_m)_{m \in [0..n_{\mathsf{mask}})}, \varDelta)\)

**Fig. 6.3:** \(\mathsf{FAEST}\) VOLE reconstruction with CRT-based masks

<!-- PDF page 42 -->

*Proof.* By Proposition 5.1, the verifier reconstructs the same commitment \(\mathsf{com}' = \mathsf{com}\) and all the non-hidden leaf seeds, i.e. all seeds \(\mathsf{sd}_{i,j}\) where \(j \ne \varDelta_i\). In particular, \(\mathsf{BAVC}.\mathsf{Reconstruct}\) does not return \(\bot\) on this opening.

VOLEReconstruct applies ConvertToVOLE to every independent small-VOLE instance. By assumption, VOLECommit and VOLEReconstruct use the same \(\mathsf{iv}\) and the same tweak \(i + 2^{31}\) in the two executions of ConvertToVOLE. Let \((\delta_{i,0}, \ldots, \delta_{i,d_i-1}) := \mathsf{BitDec}(\varDelta_i, d_i)\) for every \(i \in [0..\tau)\). Then by Proposition 5.2, for every \(t \in [0..d_i)\) we have that

\[
\mathbf{q}_{i,t} = \mathbf{v}_{i,t} \oplus \delta_{i,t} \cdot \boldsymbol{u}_i.
\]

Note that these are \(\mathbf{v}_{i,t}, \mathbf{u}_i, \mathbf{q}_{i,t}\) as directly output by ConvertToVOLE in VOLECommit, VOLEReconstruct, i.e. before correcting for the same witness.

Set \(\mathbf{c}_0 := 0^\ell\), by the definition of the correction vectors, we have \(\boldsymbol{u}_i[0..\ell) \oplus \mathbf{c}_i = \mathbf{u}\) for every \(i \in [0..\tau)\) so, after applying the correction in line 12, the \(t\)-th witness column of instance \(i\) satisfies

\[
\mathbf{q}_{i,t}^{\mathsf{corr}}[0..\ell) = \mathbf{v}_{i,t}[0..\ell) \oplus \delta_{i,t} \cdot \mathbf{u}.
\]

Let \(\mathbf{V}' := [\mathbf{V}_0 \cdots \mathbf{V}_{\tau-1}] \vert_{[0..\ell)}\) and \(\mathbf{Q}' := [\mathbf{Q}_0 \cdots \mathbf{Q}_{\tau-1}] \vert_{[0..\ell)}\), for \(\varDelta' := (\delta_{0,0}, \ldots, \delta_{0,d_0-1}, \ldots, \delta_{\tau-1,0}, \ldots, \delta_{\tau-1,d_{\tau-1}-1})^\top\), it follows for ever row \(j \in [0..\ell)\) that

\[
\mathbf{Q}'[j] = \mathbf{V}'[j] \oplus \mathbf{u}[j] \cdot (\varDelta')^\top
\]

where \(\mathbf{u}[j] \cdot (\varDelta')^\top\). By lines 31 & 32 in VOLECommit and 31 & 32 in VOLEReconstruct, we have that

\[
\mathbf{V}[j] = \mathsf{ToField}\bigl(\mathbf{V}'[j] \mathbf{W}_{\mathrm{crt}}^\top, \lambda\bigr), \qquad \mathbf{Q}[j] = \mathsf{ToField}\bigl(\mathbf{Q}'[j] \mathbf{W}_{\mathrm{crt}}^\top, \lambda\bigr).
\]

Since ToField is \(\mathbb{F}_2\)-linear, \(\mathbf{u}[j] \in \mathbb{F}_2\) and \((\varDelta')^\top \mathbf{W}_{\mathrm{crt}}^\top = (\mathbf{W}_{\mathrm{crt}} \varDelta')^\top\),

\[
\mathbf{Q}[j] = \mathsf{ToField}\bigl(\mathbf{V}'[j] \mathbf{W}_{\mathrm{crt}}^\top, \lambda\bigr) + \mathbf{u}[j] \cdot \mathsf{ToField}\bigl((\varDelta')^\top \mathbf{W}_{\mathrm{crt}}^\top, \lambda\bigr) = \mathbf{V}[j] + \mathbf{u}[j] \cdot \varDelta,
\]

therefore,

\[
\mathbf{Q}[j] = \mathbf{V}[j] + \mathbf{u}[j] \cdot \varDelta \qquad \text{for every } j \in [0..\ell),
\]

where \(\varDelta = \mathsf{ToField}(\mathbf{W}_{\mathrm{crt}} \cdot \varDelta', \lambda)\).

It remains to prove the mask relation \(\bar{\mathbf{q}}_m = \bar{\mathbf{v}}_m + \bar{\mathbf{u}}_m \cdot \varDelta\). Let \(\hat{u}_m\) and \(\hat{\varDelta}\) be the polynomial representatives of \(\bar{\mathbf{u}}_m\) and \(\varDelta\). Given \(m \in [0..n_{\mathsf{mask}})\) and \(i \in [0..\tau)\), and setting \(\ell_m := \ell + m d_0\), define

\[
A_{m,i}(x) := \sum_{t=0}^{d_i-1} \boldsymbol{u}_i[\ell_m + t] x^t, \qquad D_i(x) := \sum_{t=0}^{d_i-1} \delta_{i,t} x^t.
\]

By the definition of \(\mathbf{u}_{\mathsf{low}}^{(m)}\), the CRT-map property, and the fact that \(M_i(x)\) divides \(M_{\mathrm{tree}}(x)\), the quotient term \(\mathbf{u}_{\mathsf{hi}}^{(m)}\) used to complete \(\bar{\mathbf{u}}_m\) vanishes modulo \(M_i(x)\). Therefore,

\[
A_{m,i}(x) = \hat{u}_m(x) \bmod M_i(x)
\]

and, similarly, by the definition of \(\varDelta'\) and the CRT-map property,

\[
D_i(x) = \hat{\varDelta}(x) \bmod M_i(x).
\]

Since the mask rows receive no witness correction, for every \(t \in [0..d_i)\) we obtain from Proposition 5.2 that

\[
\mathsf{ToPoly}\bigl(\mathbf{Q}_i[\ell_m + t]; d_i\bigr) = \mathsf{ToPoly}\bigl(\mathbf{V}_i[\ell_m + t]; d_i\bigr) + \boldsymbol{u}_i[\ell_m + t] D_i(x).
\]

<!-- PDF page 43 -->

Then multiplying the equality for row \(t\) by \(x^t\), summing over \(t \in [0..d_i)\), and reducing modulo \(M_i(x)\) gives

\[
\sum_{t=0}^{d_i-1} x^t \mathsf{ToPoly}\bigl(\mathbf{Q}_i[\ell_m + t]; d_i\bigr) \equiv \sum_{t=0}^{d_i-1} x^t \mathsf{ToPoly}\bigl(\mathbf{V}_i[\ell_m + t]; d_i\bigr) + A_{m,i}(x) D_i(x) \pmod{M_i(x)}.
\]

By the definitions of \(\tilde{\mathbf{r}}_{m,i}\) and \(\tilde{\mathbf{r}}'_{m,i}\) and because ToBits is additively homomorphic, it follows that

\[
\tilde{\mathbf{r}}'_{m,i} = \tilde{\mathbf{r}}_{m,i} \oplus \mathsf{ToBits}\bigl((\hat{u}_m \bmod M_i(x))(\hat{\varDelta} \bmod M_i(x)) \bmod M_i(x); d_i\bigr).
\]

For every challenge-bit position \(j\), the VOLE column relation yields

\[
\mathbf{a}'_j = \mathbf{a}_j \oplus \varDelta'[j] \cdot \mathbf{u}[0..\lambda)
\]

by Proposition 5.2. For every gate \(e \in [0..n_{\mathsf{mult}})\), we define \(\gamma_e := \mathbf{G}[e] \cdot \varDelta'\). Then taking the linear combination selected by row \(\mathbf{G}[e]\) therefore gives

\[
L'_e = L_e^0 \oplus \gamma_e \cdot \mathbf{u}[0..\lambda) = L_e^{\gamma_e}.
\]

In this way the verifier obtains \(\boldsymbol{h}_e = \boldsymbol{h}_e^{\gamma_e}\) and applies the correction value as

\[
\tilde{q}_{m,e} = \boldsymbol{h}_e^{\gamma_e}[m] \oplus \gamma_e \cdot \mathbf{c}_{\mathsf{mult}}[m, e].
\]

If \(\gamma_e = 0\), then \(\tilde{q}_{m,e} = \boldsymbol{h}_e^0[m] = \tilde{v}_{m,e}\), otherwise if \(\gamma_e = 1\), then the definition of \(\mathbf{c}_{\mathsf{mult}}[m, e]\) gives

\[
\tilde{q}_{m,e} = \boldsymbol{h}_e^1[m] \oplus \tilde{v}_{m,e} \oplus \boldsymbol{h}_e^1[m] \oplus f_e(\bar{\mathbf{u}}_m) = \tilde{v}_{m,e} \oplus f_e(\bar{\mathbf{u}}_m)
\]

and therefore

\[
\tilde{q}_{m,e} = \tilde{v}_{m,e} \oplus \gamma_e \cdot f_e(\bar{\mathbf{u}}_m).
\]

Define

\[
\mathsf{res}_\tau(\bar{\mathbf{u}}_m, \varDelta) := (\mathsf{ToBits}\bigl((\hat{u}_m \bmod M_i(x))(\hat{\varDelta} \bmod M_i(x)) \bmod M_i(x); d_i\bigr))_{i \in \{0,\ldots,\tau-1\}}.
\]

By the definitions of \(\bar{\mathbf{v}}_m\) and \(\bar{\mathbf{q}}_m\), by \(\mathbf{x} = \mathsf{ToBits}(\mathsf{ToField}(\mathbf{x}, \lambda), \lambda)\) for \(\mathbf{x} \in \{0,1\}^\lambda\) and by the \(\mathbb{F}_2\)-linearity of ToField, we obtain

\[
\begin{aligned}
\mathsf{ToBits}(\bar{\mathbf{q}}_m + \bar{\mathbf{v}}_m; \lambda) &= \mathbf{W}_{\mathrm{tree}} \cdot \mathsf{res}_\tau(\bar{\mathbf{u}}_m, \varDelta) \oplus \mathbf{W}_{\mathrm{gate}} \cdot (\gamma_e \cdot f_e(\bar{\mathbf{u}}_m))_{e \in \{0,\ldots,n_{\mathsf{mult}}-1\}} \\
&= \mathbf{W}_{\mathrm{tree}} \cdot \mathsf{res}_\tau(\bar{\mathbf{u}}_m, \varDelta) \oplus \mathbf{W}_{\mathrm{gate}} \cdot \bigl(\bigl(\mathbf{F} \cdot \mathsf{ToBits}(\bar{\mathbf{u}}_m; \lambda)\bigr) * \bigl(\mathbf{G} \cdot \varDelta'\bigr)\bigr)
\end{aligned}
\]

Finally, by the bilinear identity (3), the right-hand side is \(\mathsf{ToBits}(\bar{\mathbf{u}}_m \cdot \varDelta; \lambda)\) and hence \(\bar{\mathbf{q}}_m = \bar{\mathbf{v}}_m + \bar{\mathbf{u}}_m \cdot \varDelta\), for every \(m \in [0..n_{\mathsf{mask}})\). \(\square\)

<!-- PDF page 44 -->

## 7 Zero-Knowledge Constraints for AES and Rijndael

This section specifies how to compute the QuickSilver proof of knowledge of the OWF for \(\mathsf{FAEST}\). Before jumping into the details, we first introduce the VOLE commitment notation and its operations and then give a high level overview of how an AES-128 encryption under a secret key \(k \in \{0,1\}^{128}\) can be performed efficiently using the VOLE commitment scheme.

### 7.1 VOLE-ZK Operations

We use the notation \(\langle x \rangle_e\) to denote a commitment to a value \(x \in \mathbb{F}_{2^e}\), where \(e \in \{1, 8, \lambda\}\), through VOLE. Note that this \(x\) exists in a subfield, but will for technical reasons in an algorithm be represented as an element in \(\mathbb{F}_{2^\lambda}\) once \(e > 1\).

In the full correlation, the signer knows \(x\) and a value \(x_0 \in \mathbb{F}_{2^\lambda}\), and the verifier knows \(\gamma_x := x_0 + x \cdot \varDelta\), where \(\varDelta \in \mathbb{F}_{2^\lambda}\) is the VOLE-ZK challenge.

We generalize this to degree-\(d\) commitments, as follows.

**Definition 7.1 (VOLE Commitment).** Let \(x \in \mathbb{F}_{2^e}\) be known to \(\mathcal{P}\). We write \(\langle x \rangle_e^d\) to represent a degree-\(d\), VOLE commitment to \(x\), meaning that \(\mathcal{P}\) knows the coefficients of a commitment polynomial \(\rho_x(X) = \rho_0 + \rho_1 \cdot X + \cdots + \rho_d \cdot X^d\), where \(\rho_d = x\) and \(\rho_0, \ldots, \rho_{d-1} \in \mathbb{F}_{2^\lambda}\), and \(\mathcal{V}\) holds the evaluation \(\gamma_x = \rho_x(\varDelta)\), for a key \(\varDelta \in \mathbb{F}_{2^\lambda}\).

We need to perform various operations on VOLE-committed values, detailed in Figure 7.1.

*Remark 7.2.*

- When computing constraints, we usually end up with some commitment \(\langle z \rangle_e^d\) such that \(z\) is supposed to be zero. In these cases, the signer does not need to store the full polynomial, since the highest coefficient \((z)\) is known to be zero. This can also save computation, since when computing \(\langle z \rangle_e^d\), the signer can skip computation of the degree-\(d\) coefficient.
- By convention, if superscript \(d\) is omitted, we assume \(d = 1\). Similarly, if subscript \(e\) is omitted, we assume \(e = 1\).

**Lemma 7.3.** Let \(\langle x \rangle_e^d\) be a VOLE commitment with commitment polynomial \(\rho_x(X)\), and let \(S \subseteq \mathbb{F}_{2^\lambda}\) be nonempty. Assume that \(\varDelta\) is uniform in \(S\) and independent of \(\rho'(X)\). Assume that \(\mathcal{P}\) sends \(\rho'(X) \in \mathbb{F}_{2^\lambda}[X]\) to \(\mathcal{V}\) such that \(\deg(\rho') \le d\) but the coefficient of \(X^d\) in \(\rho'(X)\) is not \(x\). Let \(\mathcal{V}\) accept if \(\rho'(\varDelta) = \gamma_x\), and otherwise reject. Then \(\mathcal{V}\) accepts with probability at most \(d / \lvert S \rvert\).

*Proof.* By definition, \(\gamma_x = \rho_x(\varDelta)\). Since the coefficient of \(X^d\) in \(\rho'(X)\) is not \(x\), the polynomial \(\rho'(X) - \rho_x(X)\) is nonzero and has degree at most \(d\). It therefore has at most \(d\) roots in \(\mathbb{F}_{2^\lambda}\), and hence at most \(d\) roots in \(S\). Since \(\varDelta\) is uniform in \(S\) and independent of \(\rho'(X)\), the verifier accepts with probability at most \(d / \lvert S \rvert\). \(\square\)

### 7.2 An Overview of the OWF evaluation using VOLE Commitments

An overview of the OWF evaluation is also given in Figure 7.2. At the outset, we assume that the prover has committed to the individual bits of \(k\) as \(\langle k_1 \rangle_1^1, \ldots, \langle k_{128} \rangle_1^1\).

<!-- PDF page 45 -->

**Signer:** VOLE-ZK operations

// Represent \(\langle x \rangle_e^d\) as \((x_0, \ldots, x_{d-1}, x) \in \mathbb{F}_{2^\lambda}^d \times \mathbb{F}_{2^e}\), \
// coefficients of \(\rho_x(X) = x_0 + x_1 X + \cdots + x X^d\) \
Add: \(\langle x \rangle_{e_1}^{d_1} + \langle y \rangle_{e_2}^{d_2} \to \langle z \rangle_e^d\) \
(where \(d = \max(d_1, d_2), e = \max(e_1, e_2)\)) \
1: &emsp; \(\rho_z(X) \leftarrow X^{d-d_1} \cdot \rho_x(X) + X^{d-d_2} \cdot \rho_y(X)\) \
2: &emsp; **return** \((z_0, \ldots, z_d)\) (coeffs of \(\rho_z\)) \
Add Constant: \(\langle x \rangle_e^d + c \to \langle z \rangle_e^d\) \
3: &emsp; **return** \(\rho_z(X) \leftarrow \rho_x(X) + X^d \cdot c\) \
Multiply: \(\langle x \rangle_{e_1}^{d_1} \cdot \langle y \rangle_{e_2}^{d_2} \to \langle z \rangle_e^d\) \
(where \(d = d_1 + d_2, e = \max(e_1, e_2)\)) \
4: &emsp; \(\rho_z(X) \leftarrow \rho_x(X) \rho_y(X)\) \
5: &emsp; **return** \((z_0, \ldots, z_{d_1+d_2-1}, xy)\) (coeffs of \(\rho_z\))

**Verifier:** VOLE-ZK operations

// Represent \(\langle x \rangle_e^d\) as \(\gamma_x \in \mathbb{F}_{2^\lambda}\) \
// Verifier also holds global key \(\varDelta \in \mathbb{F}_{2^\lambda}\) \
Add: \(\langle x \rangle^{d_1} + \langle y \rangle^{d_2} \to \langle z \rangle^d\) \
&emsp; **return** \(\varDelta^{d-d_1} \cdot \gamma_x + \varDelta^{d-d_2} \cdot \gamma_y\) \
Add Constant: \(\langle x \rangle_e^d + c \to \langle z \rangle_e^d\) \
&emsp; **return** \(\gamma_z = \gamma_x + \varDelta^d \cdot c\) \
Multiply: \(\langle x \rangle^{d_1} \cdot \langle y \rangle^{d_2} \to \langle z \rangle^d\) \
&emsp; **return** \(\gamma_x \cdot \gamma_y\)

**Fig. 7.1:** VOLE-ZK operations. The extension degrees \(e, e_1, e_2\) may be any combination in \(\{1, \lambda\}\). The output degree \(d\) is at most \(d_{\mathsf{zk}}\).

*Computing the key expansion.* Towards computing KeyExpansion on the aforementioned commitments to obtain commitments \(\langle \bar{k}_1 \rangle_1^1, \ldots, \langle \bar{k}_{\lambda(R+1)} \rangle_1^1\) to \(\bar{\mathbf{k}}\), all operations besides SubWord can be performed directly on either \(\langle k_1 \rangle_1^1, \ldots, \langle k_{128} \rangle_1^1\) or on commitments to outputs of SubWord without increasing the degree. Therefore, for every input \(a\) to SubWord in KeyExpansion, the prover will commit to \(b = \mathsf{SubWord}(a)\) as the bits \(\langle b_1 \rangle_1^1, \ldots, \langle b_{32} \rangle_1^1\). This, as mentioned above, then allows to obtain degree-1 commitments of all bits of \(\bar{\mathbf{k}}\) such that the commitments each are of degree \(d = 1\). To check that the commitments \(\langle b_1 \rangle_1^1, \ldots, \langle b_{32} \rangle_1^1\) to the outputs are actually consistent with the inputs \(a\) for SubWord (or rather, with the input commitments \(\langle a_1 \rangle_1^1, \ldots, \langle a_{32} \rangle_1^1\)), we perform the following operations:

1. Apply the inverse of step 2 of SubBytes on each byte of \(b\), leading to commitments \(\langle \overline{b}_1 \rangle_1^1, \ldots, \langle \overline{b}_{32} \rangle_1^1\). Note that the computation is only linear.
2. Let \(\alpha \in \mathbb{F}_{2^8}\) be the element generating \(\mathbb{F}_{2^8}\) from \(\mathbb{F}_2\). For each byte, do the following as exemplified for the first byte of \(a, b\): set \(\langle \hat{a} \rangle_8^1 = \sum_{i=1}^{8} \langle a_i \rangle_1^1 \cdot \alpha^{i-1}\) and \(\langle \hat{b} \rangle_8^1 = \sum_{i=1}^{8} \langle \overline{b}_i \rangle_1^1 \cdot \alpha^{i-1}\). Then check that the first step of the AES S-box holds.

To verify the first step, we verify that \(\langle \hat{b}^2 \rangle_8^1 \cdot \langle \hat{a} \rangle_8^1 - \langle \hat{b} \rangle_8^1\) as well as \(\langle \hat{a}^2 \rangle_8^1 \cdot \langle \hat{b} \rangle_8^1 - \langle \hat{a} \rangle_8^1\) are commitments to 0. This is sound, due to the following:

**Proposition 7.4.** Let \(\mathbb{F}\) be a field and \(x, y \in \mathbb{F}\). If \(x^2 \cdot y = x\) and \(x \cdot y^2 = y\), then

- either \(x \ne 0\) and \(y = x^{-1}\); or
- \(x = y = 0\).

*Proof.* Assume that \(x \ne 0\). Dividing both sides of \(x^2 \cdot y = x\) by \(x\) shows that \(y = x^{-1}\). Assume that \(x = 0\). By the second equation, we then have that \(x \cdot y^2 = 0 = y\). \(\square\)

Note that, in the process, this only generates commitments of degree 2: computing \(\hat{a}^2\) from \(\hat{a}\) is a \(\mathbb{F}_2\)-linear operation - by computing the linear operation on the \(\langle a_i \rangle_1^1\)-commitments before lifting to \(\mathbb{F}_{2^8}\) we can compute the square without a multiplication. This observation also holds for \(\hat{b}^2\).

*Evaluating the round functions of AES.* Both the input block \(x \in \{0,1\}^{128}\) and the output block \(y \in \{0,1\}^{128}\) of the AES-128 instance that we compute on the commitments are defined by the verification key. Moreover, consistent commitments (of degree 1) to the

<!-- PDF page 46 -->

**Fig. 7.2:** A diagrammatic overview of the QuickSilver proof of knowledge of two consecutive AES rounds in \(\mathsf{FAEST}\). The \(\mathsf{FAEST}\text{-}\mathsf{EM}\) version is similar, except that the AES key is public, so the key schedule is evaluated in the clear, rather than on degree-1 VOLE commitments.

> **[Figure description]** Data-flow diagram with a legend box below it. Columns from left to right: the plain AES computation (black), the zero-knowledge evaluation on commitments (blue and green), and the key schedule.
>
> Arrow and line styles, as defined in the legend:
>
> | Legend symbol | Legend text |
> | --- | --- |
> | solid black arrow | plain value (known to signer) |
> | black arrow into a green rounded node \(x\), then a dashed green arrow out of it | signer commits to bits of \(x\) |
> | dashed green arrow | deg-1 commitment to bit decomposition |
> | double-line green arrow | deg-1 commitment to all conjugates of a field element |
> | solid green arrow | deg-1 commitment to a field element |
> | dashed green line turning into a double-line green arrow | \(\mathbb{F}_{\mathsf{256}}/\mathbb{F}_{\mathsf{2}}.\mathsf{Conjugates}\) |
> | solid blue arrow | deg-7 commitment to a field element |
>
> Left column (plain computation, white boxes with black borders, every arrow solid black), in order:
>
> 1. \(\mathsf{state}_{2i}\) \(\to\) box \(x \mapsto x^{-1}\)
> 2. \(x \mapsto x^{-1}\) \(\to\) box \(\mathrm{Affine}\)
> 3. \(\mathrm{Affine}\) \(\to\) box \(\mathsf{ShiftRows}\)
> 4. \(\mathsf{ShiftRows}\) \(\to\) box \(\mathsf{MixColumns}\)
> 5. \(\mathsf{MixColumns}\) \(\to\) box \(\mathsf{AddRoundKey}\)
> 6. \(\mathsf{AddRoundKey}\) \(\to\) second box \(x \mapsto x^{-1}\)
> 7. second \(x \mapsto x^{-1}\) \(\to\) second box \(\mathrm{Affine}\)
> 8. second \(\mathrm{Affine}\) \(\to\) second box \(\mathsf{ShiftRows}\)
> 9. second \(\mathsf{ShiftRows}\) \(\to\) second box \(\mathsf{MixColumns}\). On this wire there is a branch: a solid black arrow goes right into the green rounded node \(w_{2i+1}\).
> 10. second \(\mathsf{MixColumns}\) \(\to\) second box \(\mathsf{AddRoundKey}\)
> 11. second \(\mathsf{AddRoundKey}\) \(\to\) \(\mathsf{state}_{2i+2}\)
>
> No key input is drawn into either \(\mathsf{AddRoundKey}\) box of the left column.
>
> Middle column, upper half (forward direction, downwards; boxes with blue borders and light blue fill):
>
> 1. Green label \(\mathsf{state}_{2i}\) \(\to\) box \(\mathsf{ZK}.\mathsf{SBoxEval}\), by a dashed green line that turns into a double-line green arrow (\(\mathbb{F}_{\mathsf{256}}/\mathbb{F}_{\mathsf{2}}.\mathsf{Conjugates}\)).
> 2. \(\mathsf{ZK}.\mathsf{SBoxEval}\) \(\to\) box \(\mathsf{ZK}.\mathsf{ShiftRows}\) (solid blue).
> 3. \(\mathsf{ZK}.\mathsf{ShiftRows}\) \(\to\) box \(\mathsf{ZK}.\mathsf{MixColumns}\) (solid blue).
> 4. \(\mathsf{ZK}.\mathsf{MixColumns}\) \(\to\) blue XOR node \(\oplus\) (solid blue).
> 5. The XOR node has a second input: \(k_{2i}\), a solid green arrow coming from the left side of \(\mathsf{KeyExpCstrnts}\) (it goes left, up, then left into the XOR node).
> 6. XOR node \(\to\) tan box \(x \stackrel{?}{=} y\) (solid blue arrow labelled \(x\)).
>
> Middle column, lower half (backward direction):
>
> 1. Node \(w_{2i+1}\) \(\to\) a dashed green line going right to a junction on the middle column between \(\mathsf{ZK}.\mathsf{InverseShiftRows}\) and \(\mathsf{ZK}.\mathsf{BitwiseMixColumns}\). From this junction one dashed green arrow goes up into \(\mathsf{ZK}.\mathsf{InverseShiftRows}\) and one dashed green arrow goes down into \(\mathsf{ZK}.\mathsf{BitwiseMixColumns}\).
> 2. \(\mathsf{ZK}.\mathsf{InverseShiftRows}\) \(\to\) upwards into box \(\mathsf{ZK}.\mathsf{InverseSBoxEval}\) (dashed green).
> 3. \(\mathsf{ZK}.\mathsf{InverseSBoxEval}\) \(\to\) upwards into the box \(x \stackrel{?}{=} y\) (solid blue arrow labelled \(y\)).
> 4. \(\mathsf{ZK}.\mathsf{BitwiseMixColumns}\) \(\to\) downwards into a green XOR node \(\oplus\) (dashed green).
> 5. The green XOR node has a second input: \(k_{2i+1}\), a dashed green arrow coming from the left side of \(\mathsf{KeyExpCstrnts}\) (it goes left, down, then left into the XOR node).
> 6. Green XOR node \(\to\) green label \(\mathsf{state}_{2i+2}\) (dashed green).
>
> The boxes \(\mathsf{ZK}.\mathsf{InverseSBoxEval}\), \(\mathsf{ZK}.\mathsf{InverseShiftRows}\) and \(\mathsf{ZK}.\mathsf{BitwiseMixColumns}\) have green borders and light green fill.
>
> Right column (key schedule):
>
> 1. \(k\) \(\to\) box \(\mathsf{KeyExpansion}\) (solid black).
> 2. \(\mathsf{KeyExpansion}\) \(\to\) green rounded node \(w\) (solid black).
> 3. \(w\) \(\to\) large green box \(\mathsf{KeyExpCstrnts}\) (dashed green).
> 4. Outputs of \(\mathsf{KeyExpCstrnts}\): \(k_{2i}\) (solid green, to the upper blue XOR node) and \(k_{2i+1}\) (dashed green, to the lower green XOR node).

<!-- PDF page 47 -->

bits of the round key for each round are available as described above. We could therefore evaluate Encrypt on input \(\mathbf{in} = x\) with commitments \(\langle \bar{k}_1 \rangle_1^1, \ldots, \langle \bar{k}_{\lambda(R+1)} \rangle_1^1\) to the round keys, using the homomorphism of the commitment scheme, and use a commitment to \(\mathbf{out}\) (as being identical to \(y\)) as part of the consistency check.

Just like KeyExpansion, all the operations in the AES round function are \(\mathbb{F}_2\)-linear, except for the inversion in the S-box. Therefore, one can use the same approach as for evaluating KeyExpansion, i.e., by committing to the output bits of SubBytes and checking consistency using relations of the form \(x^2 \cdot y = x\) and \(x \cdot y^2 = y\). This approach was used in the Round-1 version of \(\mathsf{FAEST}\) and requires to generate \((R-1) \cdot 128\) bit-commitments to commit to the outputs of each SubBytes-instance except the last SubBytes instances<sup>14</sup>.

*Matching round evaluations.* We treat odd and even rounds differently, where we will commit to the full state in even rounds, which results in only having to commit to approximately \((R-1) \cdot 64\) bits. We then evaluate, from the committed state, one round of AES “forward” on the bit commitments of the state and the S-Box. Since each S-Box output can be written as a degree-7 polynomial in its inputs, this creates VOLE commitments of degree at most 7. We evaluate the round function until the input layer of the S-Boxes in the odd round, which does not increase the degree of the VOLE commitments further. In addition, we evaluate “backwards” from the committed state of the next even round (or the public output) using the bit commitment to the round keys. We again evaluate the non-linear part of the S-Box, now backwards, obtaining degree-7 VOLE commitments. Note that if commitments to the even round states are correct, then these degree-7 forward and backward commitments must now be commitments to the same secret.

*Optimizing the S-Box evaluation.* Evaluating the S-Boxes directly on the bit commitments is computationally suboptimal, as many VOLE commitments must be multiplied in the process. Towards implementing backward evaluation (which is simpler), observe that squaring \(x \in \mathbb{F}_{2^8}\) (and, more generally, computing all Galois conjugates of \(x\)) is a linear operation on the bit decomposition. We thus compute \(x^{-1} = x^{254}\) by precomputing the bit decompositions of the Galois conjugates, lifting those into \(\mathbb{F}_{2^8}\) and computing the inverse using 6 multiplications. We thus obtain \(\langle \cdot \rangle_8^7\) commitments to the S-Box inputs, which is sufficient to the check outlined above.

We then aim to use the same computational optimization to evaluate the S-Box forward, starting from a bit decomposition of its input. However, the SubBytes procedure consists of the inversion step, followed by an affine transformation on the bit decomposition of the inverse. However, as we now have \(\langle \cdot \rangle_8^7\) commitments (and not to the bit decomposition), the affine step is not directly applicable. However, we can also compute the Galois conjugates of the S-Box outputs and use that any \(\mathbb{F}_2\)-linear function can be expressed as a \(\mathbb{F}_{2^8}\)-linear combination of Galois conjugates (Remark **??**). We then further lower the number of VOLE multiplications by analyzing which terms are re-used when computing the conjugates, and applying the affine step directly without explicitly computing all conjugates in full. Note that the AES round function after the S-Box is \(F_{2^8}\)-linear in these outputs up until the inputs of the next S-Boxes, and we can apply AddRoundKey, MixColumns and ShiftRows with minor modifications on the \(\langle \cdot \rangle_8^7\) commitments.

Now we proceed with a more formal specification of the AES proof. The principal \(\mathsf{FAEST}\) algorithms use the following building blocks to perform AES and Rijndael related operations to compute the QuickSilver proof of knowledge of the OWF for the \(\mathsf{FAEST}\text{-}\lambda\) parameter sets.

- Section 7.6: \(\mathsf{FAEST}.\mathsf{ExtendWitness}\) in Figure 7.13

<sup>14</sup> Their output bits can be derived from the bits of \(y\) after reversing the linear operations and by subtracting the last round key.

<!-- PDF page 48 -->

\(\mathsf{Signer}.\mathsf{ConstantToVOLE}(\mathbf{x} \in \mathbb{F}_2^n)\)

1: **return** \(\langle \mathbf{x} \rangle := (\mathbf{0}, \mathbf{x}) \in \mathbb{F}_{2^\lambda}^n \times \mathbb{F}_2^n\)

\(\mathsf{Verifier}.\mathsf{ConstantToVOLE}(\mathbf{x} \in \mathbb{F}_2^n)\)

1: // verifier holds \(\varDelta \in \mathbb{F}_{2^\lambda}\) \
2: **return** \(\langle \mathbf{x} \rangle := \mathbf{x} \cdot \varDelta \in \mathbb{F}_{2^\lambda}^n\)

\(\mathsf{Signer}.\mathsf{DegLift}(\langle \boldsymbol{z} \rangle_e^d; f)\)

NEW: this function now lifts to higher degrees.

**Input:** Commitment of degree \(d\), \(f \in \mathbb{N}\) \
**Output:** Commitment of degree \(d + f\) \
1: // parse \(\langle \boldsymbol{z} \rangle_e^d\) as poly \(\boldsymbol{z} x^d + \sum_{i=0}^{d-1} \boldsymbol{z}_i x^i\), \
2: // where \(\boldsymbol{z} = \mathbf{0} \in \mathbb{F}_{2^e}^n\) and \(\boldsymbol{z}_i \in \mathbb{F}_{2^\lambda}^n\) \
3: **return** \(\langle \boldsymbol{z} \rangle_e^{d+f} := (\underbrace{\mathbf{0}, \ldots, \mathbf{0}}_{f \text{ times}}, \boldsymbol{z}_0, \ldots, \boldsymbol{z}_{d-1}, \mathbf{0}) \in (\mathbb{F}_{2^\lambda}^n)^{d+f} \times \mathbb{F}_{2^e}^n\)

\(\mathsf{Verifier}.\mathsf{DegLift}(\langle \boldsymbol{z} \rangle_e^d; f)\)

NEW: this function now lifts to higher degrees.

**Input:** Commitment of degree \(d\), \(f \in \mathbb{N}\) \
**Output:** Commitment of degree \(d + f\) \
1: // Parse \(\langle \boldsymbol{z} \rangle_e^d\) as \(\boldsymbol{\gamma}_x \in \mathbb{F}_{2^\lambda}^n\) \
2: **return** \(\langle \boldsymbol{z} \rangle_e^{d+f} := \boldsymbol{\gamma}_x \cdot \varDelta^f \in \mathbb{F}_{2^\lambda}^n\)

**Fig. 7.3:** Auxiliary operations used for constraints

- Section 7.7: \(\mathsf{FAEST}.\mathsf{KeyExpFwd}\) in Figure 7.14.
- Section 7.7: \(\mathsf{FAEST}.\mathsf{KeyExpBkwd}\) in Figure 7.15.
- Section 7.7: \(\mathsf{FAEST}.\mathsf{KeyExpCstrnts}\) in Figure 7.16.
- Section 7.8: \(\mathsf{FAEST}.\mathsf{EncCstrnts}\) in Figure 7.17.

Before introducing these procedures, we describe some more elementary building blocks.

### 7.3 Building Blocks for VOLE-ZK

In Figure 7.3, we have procedures ConstantToVOLE and DegLift. These are given in two versions, one for the signer and one for the verifier.

- \(\mathsf{Signer}.\mathsf{ConstantToVOLE}(\mathbf{x} \in \mathbb{F}_2^n)\): Produces a degree-1 commitment \(\langle \mathbf{x} \rangle^1\) in \(\mathbb{F}_{2^\lambda}^n \times \mathbb{F}_2^n\), effectively storing the bit-string \(\mathbf{x}\) in the second component.
- Conversely, \(\mathsf{Verifier}.\mathsf{ConstantToVOLE}(\mathbf{x})\) multiplies \(\mathbf{x}\) by the global difference \(\varDelta \in \mathbb{F}_{2^\lambda}\) and so obtains an \(\mathbb{F}_{2^\lambda}\)-commitment from the verifier’s standpoint.
- DegLift extends a degree-\(d\) commitment (resp. from the signer or verifier) to a degree-\(d + f\) commitment, placing zeros in the unneeded coefficients. This is used when a procedure generates a deg \(< d_{\mathsf{zk}}\) polynomial in \(\mathbb{F}_{2^\lambda}[x]\) and we wish to embed it consistently in a deg \(= d_{\mathsf{zk}}\) polynomial for the QuickSilver proof. The signer and verifier each have a slightly different way of “shifting” such polynomials.

Throughout the rest of this section, we will simply use ConstantToVOLE or DegLift directly in algorithms, and the implementation has to choose based on the context to use the \(\mathsf{Signer}\) or \(\mathsf{Verifier}\) version.

### 7.4 AES-related field arithmetic in VOLE-ZK

This section introduces some basic functions used to emulate the field arithmetic of the \(\mathbb{F}_{2^8}\)-field used in AES to be emulated in VOLE-ZK.

- \(\mathsf{ZK}.\mathsf{ByteCombine}\) (Figure 7.4): It combines vectors of committed 8 bits into one committed field element of \(\mathbb{F}_{2^\lambda}\), which embeds an \(\mathbb{F}_{2^8}\) element consistent with the AES polynomial representation.
- SquareBits, SquareAndCombine (Figure 7.5): It computes the square of VOLE commitments bit-by-bit within \(\mathbb{F}_{2^8}\). It crucially uses the linearity of the (Frobenius) map in characteristic 2. SquareBits takes bits as input and returns bits, while SquareAndCombine lifts the outputs of SquareBits to the corresponding element in \(\mathbb{F}_{2^8}\).

<!-- PDF page 49 -->

**\(\mathsf{ZK}.\mathsf{ByteCombine}(\langle x_0 \rangle_1^d, \ldots, \langle x_7 \rangle_1^d; \lambda)\)**

**Input:** \(\langle x_i \rangle_1^d\): bit commitments representing an element in \(\mathbb{F}_{2^8}\) \
**Output:** \(\langle \boldsymbol{y} \rangle_8^d\): \(\mathbb{F}_{2^8}\) commitment to encoded value \
1 : **let** \(\alpha_8 \in \mathbb{F}_{2^\lambda}\) // Basis element of \(\mathbb{F}_{2^8}\) within \(\mathbb{F}_{2^\lambda}\) \
2 : **return** \(\langle \boldsymbol{y} \rangle_8^d := \sum_{i=0}^{7} \langle x_i \rangle_1^d \cdot \alpha_8^i\)

**Fig. 7.4:** Lifting 8 committed bits to a committed byte in \(\mathbb{F}_{2^\lambda}\).

- \(\mathbb{F}_{\mathsf{256}}/\mathbb{F}_{\mathsf{2}}.\mathsf{Conjugates}\) (Figure 7.5): the algorithm computes the Galois conjugates (the powers \(x^{2^i}\)) of \(\mathbb{F}_{2^8}\) field elements through repeated squaring operations. The algorithm takes as input commitments to state bits, and outputs a vector of commitments corresponding to the conjugates of each bytes in the state treated as \(\mathbb{F}_{2^8}\) field elements.

### 7.5 Building Blocks for AES and Rijndael in VOLE-ZK

In this section, we describe the core AES/Rijndael operations in the context of a VOLE-based ZK proof.

*Affine Map on Bytes.* The inputs to the affine map are VOLE commitments to bytes in \(\mathbb{F}_{2^8}\), each packing exactly an inverted field element. As described in SubBytes, we must now apply an \(\mathbb{F}_2\)-linear operation on the individual bits. Using **??**, we can instead precompute public coefficients in \(\mathbb{F}_{2^8}\) and express the linear function in terms of the coefficients and the Galois conjugates (i.e. Frobenius automorphisms) of the field element. These elements are exactly

\[
(\chi_0, \ldots, \chi_8) = (\mathtt{0x05}, \mathtt{0x09}, \mathtt{0xf9}, \mathtt{0x25}, \mathtt{0xf4}, \mathtt{0x01}, \mathtt{0xb5}, \mathtt{0x8f}, \mathtt{0x63})
\]

and we can apply linear layer on \(x \in \mathbb{F}_{2^8}\) as

\[
\zeta_8 + \zeta_7 \cdot \sigma^7(x) + \zeta_6 \cdot \sigma^6(x) + \cdots + \zeta_0 \cdot x,
\]

where \(\zeta_i = \mathsf{ByteCombine}(\chi_i; \lambda)\) lifts the constants to \(\mathbb{F}_{2^\lambda}\).

*Inverse Affine Map.* The inverse affine map, Figure 7.6, processes the entire state by operating on each byte, where each byte is represented by eight degree-1 commitments to bits, \(\langle x_{i,0} \rangle, \ldots, \langle x_{i,7} \rangle\). For each byte \(i\) and bit position \(j \in \{0, \ldots, 7\}\), the inverse affine transformation is computed as

\[
y_{i,j} = x_{i,(j-1) \bmod 8} \oplus x_{i,(j-3) \bmod 8} \oplus x_{i,(j-6) \bmod 8} \oplus c_j,
\]

where \(c_j\) equals 1 if \(j \in \{0, 2\}\) and 0 otherwise. In the implementation, the constant bit \(c_j\) is converted into a VOLE commitment using the function \(\mathsf{ConstantToVOLE}(c_j)\), which maps the Boolean constant \(c_j\) to its corresponding commitment.

#### 7.5.1 S-Box Evaluation.

*Inverse S-Box.* The function \(\mathsf{ZK}.\mathsf{InverseSBoxEval}\) in Figure 7.7 obtains as inputs all the \(N_{\mathsf{st}\text{-}\mathsf{bits}}\) bits of the state as VOLE commitments. It then first applies \(\mathsf{ZK}.\mathsf{InverseAffine}\) to apply the inverse affine layer of the S-Box, and then evaluates the map \(x \mapsto x^{254}\) in \(\mathbb{F}_{2^8}\). For each byte \(x\) of the state — given in bit-decomposed form — the \(\mathsf{ZK}.\mathbb{F}_{\mathsf{256}}/\mathbb{F}_{\mathsf{2}}.\mathsf{Conjugates}\) algorithm repeatedly applies the Frobenius map to compute all the \(2^i\)-th powers of \(x\), embedded into \(\mathbb{F}_{2^\lambda}\). Using these, we multiply \(x^2, \ldots, x^{2^7}\), yielding the result \(x^{254}\).

<!-- PDF page 50 -->

**\(\mathsf{SquareBits}(\langle x_0 \rangle, \ldots, \langle x_7 \rangle)\)**

**Input:** \(\langle x_i \rangle\): bit commitments representing \
&emsp;&emsp;an element in \(\mathbb{F}_{2^8}\) \
**Output:** \(\langle y_i \rangle\): bit commitments representing \
1 : square in \(\mathbb{F}_{2^8}\) \
2 : \(\langle y_0 \rangle \leftarrow \langle x_0 \rangle + \langle x_4 \rangle + \langle x_6 \rangle\) \
3 : \(\langle y_1 \rangle \leftarrow \langle x_4 \rangle + \langle x_6 \rangle + \langle x_7 \rangle\) \
4 : \(\langle y_2 \rangle \leftarrow \langle x_1 \rangle + \langle x_5 \rangle\) \
5 : \(\langle y_3 \rangle \leftarrow \langle x_4 \rangle + \langle x_5 \rangle + \langle x_6 \rangle + \langle x_7 \rangle\) \
6 : \(\langle y_4 \rangle \leftarrow \langle x_2 \rangle + \langle x_4 \rangle + \langle x_7 \rangle\) \
7 : \(\langle y_5 \rangle \leftarrow \langle x_5 \rangle + \langle x_6 \rangle\) \
8 : \(\langle y_6 \rangle \leftarrow \langle x_3 \rangle + \langle x_5 \rangle\) \
9 : \(\langle y_7 \rangle \leftarrow \langle x_6 \rangle + \langle x_7 \rangle\) \
10 : **return** \((\langle y_0 \rangle, \ldots, \langle y_7 \rangle)\)

**\(\mathsf{SquareAndCombine}(\langle x_0 \rangle, \ldots, \langle x_7 \rangle; \lambda)\)**

**Input:** \(\langle x_i \rangle\): bit commitments representing \
&emsp;&emsp;an element in \(\mathbb{F}_{2^8}\) \
**Output:** \(\langle \boldsymbol{y} \rangle_8\): commitment to \(\mathbb{F}_{2^8}\) value of square \
1 : \(\langle y_0 \rangle, \ldots, \langle y_7 \rangle \leftarrow \mathsf{SquareBits}(\langle x_0 \rangle, \ldots, \langle x_7 \rangle)\) \
2 : **return** \(\mathsf{ZK}.\mathsf{ByteCombine}(\langle y_0 \rangle, \ldots, \langle y_7 \rangle; \lambda)\)

**\(\mathbb{F}_{\mathsf{256}}/\mathbb{F}_{\mathsf{2}}.\mathsf{Conjugates}(\langle s_0 \rangle, \ldots, \langle s_{N_{\mathsf{st}\text{-}\mathsf{bits}}-1} \rangle)\)**

**Input:** \(\langle s_i \rangle\): commitments to state bits \
**Output:** \(\langle \boldsymbol{y}_{i,j} \rangle_8\), for \(i \in [0..N_{\mathsf{st}\text{-}\mathsf{bytes}}), j \in [0..8)\): commitments to the conjugates of each byte in the state \
1 : **for** \(i \in [0..N_{\mathsf{st}\text{-}\mathsf{bytes}})\) **do** \
2 : &emsp;\(\langle \mathbf{x}_0 \rangle := (\langle s_{8i} \rangle, \ldots, \langle s_{8i+7} \rangle)\) \
3 : &emsp;**for** \(j \in [0..6]\) **do** \
4 : &emsp;&emsp;// Compute conjugates \(x^{2^j}\) by repeated squaring in \(\mathbb{F}_{2^8}\) \
5 : &emsp;&emsp;\(\langle \boldsymbol{y}_{i,j} \rangle_8 \leftarrow \mathsf{ZK}.\mathsf{ByteCombine}\big(\langle \mathbf{x}_j \rangle, \lambda\big)\) \
6 : &emsp;&emsp;\(\langle \mathbf{x}_{j+1} \rangle \leftarrow \mathsf{SquareBits}\big(\langle \mathbf{x}_j \rangle\big)\) \
7 : &emsp;\(\langle \boldsymbol{y}_{i,7} \rangle_8 \leftarrow \mathsf{ZK}.\mathsf{ByteCombine}\big(\langle \mathbf{x}_7 \rangle, \lambda\big)\) \
8 : **return** \((\langle \boldsymbol{y}_{0,0} \rangle_8, \ldots, \langle \boldsymbol{y}_{N_{\mathsf{st}\text{-}\mathsf{bytes}}-1,7} \rangle_8)\)

**Fig. 7.5:** Bitwise squaring and conjugates of VOLE commitments in \(\mathbb{F}_{2^8}\)

**\(\mathsf{ZK}.\mathsf{InverseAffine}(\langle \mathtt{state}\text{-}\mathtt{bits} \rangle_1; n)\)**

1 : **Input:** For each byte \(i \in [0..n)\), commitments \(\langle x_{i,j} \rangle_1\) to \(x_{i,j} \in \mathbb{F}_2\) for \(j \in \{0, \ldots, 7\}\). \
2 : **Output:** For each byte \(i\), commitments \(\langle y_{i,j} \rangle_1\) to \(y_{i,j} \in \mathbb{F}_2\) for \(j \in \{0, \ldots, 7\}\) \
3 : **for** \(i \in [0..n)\) **do** \
4 : &emsp;**for** \(j \in [0..8)\) **do** \
5 : &emsp;&emsp;\(c_j \leftarrow 1\) **if** \(j \in \{0, 2\}\) **else** \(0\) \
6 : &emsp;&emsp;\(\langle y_{i,j} \rangle \leftarrow \langle x_{i,(j-1) \bmod 8} \rangle + \langle x_{i,(j-3) \bmod 8} \rangle + \langle x_{i,(j-6) \bmod 8} \rangle + \mathsf{ConstantToVOLE}(c_j)\) \
7 : **return** \(((\langle y_{i,0} \rangle, \ldots, \langle y_{i,7} \rangle))_{i \in [0..n)}\)

**Fig. 7.6:** Inverse affine layer on the entire state. Each byte is processed as an 8-bit Boolean circuit in \(\mathbb{F}_2\).

*Forwards S-Box.* The function \(\mathsf{ZK}.\mathsf{SBoxEval}\) in Figure 7.7 obtains as inputs all the \(N_{\mathsf{st}\text{-}\mathsf{bits}}\) bits of the state as VOLE commitments. Towards understanding the forward S-Box evaluation algorithm, let us consider the individual steps of the S-Box:

1. To compute the Galois conjugates of \(x^{254}\) based on powers \(x, x^2, \ldots, x^{128}\), note that the exponents \(a_i = 254 \cdot 2^i \bmod 255\) are actually the powers

\[
254, 253, 251, 247, 239, 223, 191, 127
\]

<!-- PDF page 51 -->

**\(\mathsf{ZK}.\mathsf{InverseSBoxEval}(\langle \mathtt{state}\text{-}\mathtt{bits} \rangle)\)**

&emsp;&emsp;NEW: this whole procedure \
**Input:** Commitments to state bits after inverse shift rows \
**Output:** Commitments to \(N_{\mathsf{st}\text{-}\mathsf{bytes}}\) S-Box inputs, packed as bytes \
1 : \(\langle \mathbf{s} \rangle := \mathsf{InverseAffine}(\langle \mathtt{state}\text{-}\mathtt{bits} \rangle; N_{\mathsf{st}\text{-}\mathsf{bytes}})\) // bit-wise \
2 : // \(s_{\mathrm{conj},i,j} = s_i^{2^j} \in \mathbb{F}_{2^8}\), where \(s_i\) is \(i\)-th byte of \(\mathbf{s}\), for \(j \in [0..7]\) \
3 : \((\langle \boldsymbol{s}_{\mathrm{conj},0,0} \rangle_8, \ldots, \langle \boldsymbol{s}_{\mathrm{conj},N_{\mathsf{st}\text{-}\mathsf{bytes}}-1,7} \rangle_8) := \mathbb{F}_{\mathsf{256}}/\mathbb{F}_{\mathsf{2}}.\mathsf{Conjugates}(\langle \mathbf{s} \rangle)\) // prepare for inverses \
4 : **for** \(j \in [0..N_{\mathsf{st}\text{-}\mathsf{bytes}})\) **do** \
5 : &emsp;// Inverse \(x \mapsto x^{254}\) \
6 : &emsp;\(\langle \boldsymbol{b}_j \rangle_8^7 := \prod_{i=1}^{7} \langle \boldsymbol{s}_{\mathrm{conj},j,i} \rangle_8\) \
7 : **return** \((\langle \boldsymbol{b}_0 \rangle_8^7, \ldots, \langle \boldsymbol{b}_{N_{\mathsf{st}\text{-}\mathsf{bytes}}-1} \rangle_8^7)\)

**\(\mathsf{ZK}.\mathsf{SBoxEval}(\langle \mathtt{state}\text{-}\mathtt{bits} \rangle)\)**

&emsp;&emsp;NEW: this whole procedure \
**Input:** Commitments to state bits \
**Output:** Commitments to \(N_{\mathsf{st}\text{-}\mathsf{bytes}}\) S-Box outputs, including affine layer \
1 : \((\langle \boldsymbol{s}_{\mathrm{conj},0,0} \rangle_8, \ldots, \langle \boldsymbol{s}_{\mathrm{conj},N_{\mathsf{st}\text{-}\mathsf{bytes}}-1,7} \rangle_8) := \mathbb{F}_{\mathsf{256}}/\mathbb{F}_{\mathsf{2}}.\mathsf{Conjugates}(\langle \mathtt{state}\text{-}\mathtt{bits} \rangle)\) // Output in bytes \
2 : // Coefficients for the affine layer over \(\mathbb{F}_{2^8}\); \(\zeta_i\) lifts these to \(\mathbb{F}_{2^\lambda}\) (can be precomputed) \
3 : \((\chi_0, \ldots, \chi_8) = (\mathtt{0x05}, \mathtt{0x09}, \mathtt{0xf9}, \mathtt{0x25}, \mathtt{0xf4}, \mathtt{0x01}, \mathtt{0xb5}, \mathtt{0x8f}, \mathtt{0x63})\) \
4 : **for** \(i \in [0..8]\) **do** \
5 : &emsp;\(\zeta_i = \mathsf{ByteCombine}(\chi_i; \lambda)\) \
6 : **for** \(j \in [0..N_{\mathsf{st}\text{-}\mathsf{bytes}})\) **do** \
7 : &emsp;// Compute exponentiation and sum more efficiently using prefixes and including the \(\zeta_i\)’s \
8 : &emsp;**for** \(i \in [0..4)\) **do** \
9 : &emsp;&emsp;\(\langle p_{1,i} \rangle_8^2 := \langle \boldsymbol{s}_{\mathrm{conj},j,2i} \rangle_8 \cdot \langle \boldsymbol{s}_{\mathrm{conj},j,2i+1} \rangle_8\) \
10 : &emsp;&emsp;\(\langle f_{1,i} \rangle_8 := \zeta_{2i} \cdot \langle \boldsymbol{s}_{\mathrm{conj},j,2i+1} \rangle_8 + \zeta_{2i+1} \cdot \langle \boldsymbol{s}_{\mathrm{conj},j,2i} \rangle_8\) \
11 : &emsp;**for** \(i \in [0..2)\) **do** \
12 : &emsp;&emsp;\(\langle p_{2,i} \rangle_8^4 := \langle p_{1,2i} \rangle_8^2 \cdot \langle p_{1,2i+1} \rangle_8^2\) \
13 : &emsp;&emsp;\(\langle f_{2,i} \rangle_8^3 := \langle f_{1,2i} \rangle_8 \cdot \langle p_{1,2i+1} \rangle_8^2 + \langle f_{1,2i+1} \rangle_8 \cdot \langle p_{1,2i} \rangle_8^2\) \
14 : &emsp;\(\langle \mathsf{state}_j \rangle_8^7 := \langle f_{2,0} \rangle_8^3 \cdot \langle p_{2,1} \rangle_8^4 + \langle f_{2,1} \rangle_8^3 \cdot \langle p_{2,0} \rangle_8^4 + \zeta_8\) \
15 : **return** \(\langle \mathsf{state}_0 \rangle_8^7, \ldots, \langle \mathsf{state}_{N_{\mathsf{st}\text{-}\mathsf{bytes}}-1} \rangle_8^7\)

**Fig. 7.7:** Forward and backward S-box evaluation on committed state bits.

of \(x\) in \(\mathbb{F}_{2^8}\). These powers can be computed as \(\sigma^i(x^{254}) = \prod_{k=0,k\neq i}^{7} x^{2^k}\).

2. We then need to apply the affine layer based on the Galois conjugates of the inverse \(x^{254}\), using the formula

\[
S(x) = \zeta_8 + \sum_{i=0}^{7} \zeta_i \, \sigma^i(x^{254})
\]

where each \(\zeta_i = \mathsf{ByteCombine}(\chi_i; \lambda)\) is derived using the constant \(\chi_i \in \mathbb{F}_{2^8}\) that can be obtained from Lagrange interpolation of the affine layer.

However, we observe that the sum can be computed more efficiently: we can rewrite the sum

\[
\sum_{i=0}^{7} \zeta_i \sigma^i(x^{254}) = \sum_{i=0}^{7} \zeta_i \prod_{k=0,k\neq i}^{7} x^{2^k}
\]

<!-- PDF page 52 -->

Notice that the terms of \(\zeta_0, \ldots, \zeta_3\) share the factor \(p_{2,1} = x^{2^4} \cdots x^{2^7}\), while \(\zeta_4, \ldots, \zeta_7\) share the factor \(p_{2,0} = x^{2^0} \cdots x^{2^3}\). Thus we can rewrite the sum as

\[
\sum_{i=0}^{7} \zeta_i \sigma^i(x^{254}) = p_{2,1} \cdot \sum_{i=0}^{3} \zeta_i \prod_{k=0,k\neq i}^{3} x^{2^k} + p_{2,0} \cdot \sum_{i=4}^{7} \zeta_i \prod_{k=4,k\neq i}^{7} x^{2^k} .
\]

Thus, instead of computing 8 products of 7 VOLE-commitments, we can instead precompute commitments to \(p_{2,0}, p_{2,1}\) and then compute a sum, reducing the number of non-linear multiplications.

We can now recursively apply the same technique, observing that e.g. the first summand \(\sum_{i=0}^{3} \zeta_i \prod_{k=0,k\neq i}^{3} x^{2^k}\) can again be written as a sum \(\sum_{i=0}^{1} \zeta_i \prod_{k=0,k\neq i}^{3} x^{2^k} + \sum_{i=2}^{3} \zeta_i \prod_{k=0,k\neq i}^{3} x^{2^k}\), whose first summation (including \(\zeta_0, \zeta_1\)) contains a \(x^{2^2} \cdot x^{2^3}\) factor, while the second summation (including \(\zeta_2, \zeta_3\)) has a factor \(x \cdot x^2\) that can be precomputed.

Overall, this technique reduces the cost of the S-box evaluation from 18 non-linear multiplications down to 12.

#### 7.5.2 MixColumns, ShiftRows and AddRoundKey

We describe here the remaining AES/Rijndael operations.

- \(\mathsf{ZK}.\mathsf{MixColumns}\) (Figure 7.8): This procedure implements the MixColumns transformation on committed state bytes. It takes as input a sequence of degree-7 commitments to bytes (elements of \(\mathbb{F}_{2^8}\)). The output is a new sequence of degree-7 commitments obtained by mixing each column according to the MixColumns linear transformation.

- \(\mathsf{ZK}.\mathsf{BitwiseMixColumns}\) (Figure 7.9): This procedure performs the MixColumns operation at the bit level on the committed state bits. It processes the state byte-by-byte by first extracting bit-level representations of each byte, then applying a linear combination (multiplication by constants in \(\mathbb{F}_{2^8}\)) and recombining the results, all while preserving the VOLE commitment structure.

**\(\mathsf{ZK}.\mathsf{MixColumns}(\langle \boldsymbol{x} \rangle_8^7)\)**

**Input:** \(\langle \boldsymbol{x} \rangle_8^7 = (\langle x_0 \rangle_8^7, \ldots, \langle x_{(N_{\mathsf{st}\text{-}\mathsf{bytes}}-1)} \rangle_8^7)\), each \(\langle x_i \rangle_8^7\) is degree-7 commitment to \(x_i \in \mathbb{F}_{2^8} \subset \mathbb{F}_{2^\lambda}\) \
**Output:** \(\langle \boldsymbol{y} \rangle_8^7 = (\langle y_0 \rangle_8^7, \ldots, \langle y_{(N_{\mathsf{st}\text{-}\mathsf{bytes}}-1)} \rangle_8^7)\), each \(\langle y_i \rangle_8^7\) is degree-7 commitment to \(y_i \in \mathbb{F}_{2^8} \subset \mathbb{F}_{2^\lambda}\) \
1 : \(\nu_1 \leftarrow \mathsf{ByteCombine}(\mathtt{0x01}; \lambda)\) \
2 : \(\nu_2 \leftarrow \mathsf{ByteCombine}(\mathtt{0x02}; \lambda)\) \
3 : \(\nu_3 \leftarrow \mathsf{ByteCombine}(\mathtt{0x03}; \lambda)\) \
4 : **for** \(c \in [0..N_{\mathsf{st}})\) **do** \
5 : &emsp;\(i_0 \leftarrow 4c, \; i_1 \leftarrow 4c+1, \; i_2 \leftarrow 4c+2, \; i_3 \leftarrow 4c+3\) \
6 : &emsp;// Compute \(\langle y[i_0..i_3] \rangle\) via \((2, 3, 1, 1)\) or \((4, 5, 1, 1)\) in \(\mathbb{F}_{2^8}\). \
7 : &emsp;\(\langle y_{i_0} \rangle_8^7 \leftarrow \langle x_{i_0} \rangle_8^7 \cdot \nu_2 + \langle x_{i_1} \rangle_8^7 \cdot \nu_3 + \langle x_{i_2} \rangle_8^7 \cdot \nu_1 + \langle x_{i_3} \rangle_8^7 \cdot \nu_1\) \
8 : &emsp;\(\langle y_{i_1} \rangle_8^7 \leftarrow \langle x_{i_0} \rangle_8^7 \cdot \nu_1 + \langle x_{i_1} \rangle_8^7 \cdot \nu_2 + \langle x_{i_2} \rangle_8^7 \cdot \nu_3 + \langle x_{i_3} \rangle_8^7 \cdot \nu_1\) \
9 : &emsp;\(\langle y_{i_2} \rangle_8^7 \leftarrow \langle x_{i_0} \rangle_8^7 \cdot \nu_1 + \langle x_{i_1} \rangle_8^7 \cdot \nu_1 + \langle x_{i_2} \rangle_8^7 \cdot \nu_2 + \langle x_{i_3} \rangle_8^7 \cdot \nu_3\) \
10 : &emsp;\(\langle y_{i_3} \rangle_8^7 \leftarrow \langle x_{i_0} \rangle_8^7 \cdot \nu_3 + \langle x_{i_1} \rangle_8^7 \cdot \nu_1 + \langle x_{i_2} \rangle_8^7 \cdot \nu_1 + \langle x_{i_3} \rangle_8^7 \cdot \nu_2\) \
11 : **return** \(\langle \boldsymbol{y} \rangle_8^7\)

**Fig. 7.8:** MixColumns applied to commitments to bytes

<!-- PDF page 53 -->

**\(\mathsf{ZK}.\mathsf{BitwiseMixColumns}(\langle s_0 \rangle, \ldots, \langle s_{N_{\mathsf{st}\text{-}\mathsf{bits}}-1} \rangle)\)**

**Input:** \(\langle s_i \rangle\): commitments to state bits \
**Output:** \(\langle o_i \rangle\): commitments to state bits after MixColumns Operation \
1 : **for** \(c \in [0..N_{\mathsf{st}})\) **do** \
2 : &emsp;**for** \(r \in [0..4)\) **do** \
3 : &emsp;&emsp;// Read byte from input, and multiply by \(\alpha \in \mathbb{F}_{256} = \mathbb{F}_2[\alpha]/(\alpha^8 + \alpha^4 + \alpha^3 + \alpha + 1)\) \
4 : &emsp;&emsp;\(\langle \mathbf{a}^{(r)} \rangle := (\langle s_{32 \cdot c + 8 \cdot r} \rangle, \ldots, \langle s_{32 \cdot c + 8 \cdot r + 7} \rangle)\) \
5 : &emsp;&emsp;\(\langle \mathbf{b}^{(r)} \rangle := \langle (a_7^{(r)}, a_0^{(r)} + a_7^{(r)}, a_1^{(r)}, a_2^{(r)} + a_7^{(r)}, a_3^{(r)} + a_7^{(r)}, a_4^{(r)}, a_5^{(r)}, a_6^{(r)}) \rangle\) \
6 : &emsp;\(\langle \mathbf{o}_{4c+0} \rangle \leftarrow \langle \mathbf{b}^{(0)} + \mathbf{a}^{(3)} + \mathbf{a}^{(2)} + \mathbf{b}^{(1)} + \mathbf{a}^{(1)} \rangle\) \
7 : &emsp;\(\langle \mathbf{o}_{4c+1} \rangle \leftarrow \langle \mathbf{b}^{(1)} + \mathbf{a}^{(0)} + \mathbf{a}^{(3)} + \mathbf{b}^{(2)} + \mathbf{a}^{(2)} \rangle\) \
8 : &emsp;\(\langle \mathbf{o}_{4c+2} \rangle \leftarrow \langle \mathbf{b}^{(2)} + \mathbf{a}^{(1)} + \mathbf{a}^{(0)} + \mathbf{b}^{(3)} + \mathbf{a}^{(3)} \rangle\) \
9 : &emsp;\(\langle \mathbf{o}_{4c+3} \rangle \leftarrow \langle \mathbf{b}^{(3)} + \mathbf{a}^{(2)} + \mathbf{a}^{(1)} + \mathbf{b}^{(0)} + \mathbf{a}^{(0)} \rangle\) \
10 : **return** \(\langle \mathbf{o}_0 \parallel \mathbf{o}_1 \parallel \cdots \parallel \mathbf{o}_{(N_{\mathsf{st}\text{-}\mathsf{bytes}}-1)} \rangle\)

**Fig. 7.9:** MixColumns operation performed on commitments to bits.

**\(\mathsf{ZK}.\mathsf{ShiftRows}(\langle \mathsf{state} \rangle)\)**

**Input:** \(\mathsf{state} = (\langle s_0 \rangle_8^7, \ldots, \langle s_{(N_{\mathsf{st}\text{-}\mathsf{bytes}}-1)} \rangle_8^7)\) in byte order (each \(\langle s_i \rangle_8^7\) is a commitment to \(s_i\) in \(\mathbb{F}_{2^8}\)). \
**Output:** \(\mathsf{state}' = (\langle s'_0 \rangle_8^7, \ldots, \langle s'_{(N_{\mathsf{st}\text{-}\mathsf{bytes}}-1)} \rangle_8^7)\), with each row \(r\) shifted left by \(r\) positions. \
1 : // Internally, AES stores the \(N_{\mathsf{st}\text{-}\mathsf{bytes}}\) bytes in a \(4 \times N_{\mathsf{st}}\) matrix by column. \
2 : // Let \(\langle s_{4c+r} \rangle_8^7\) be the commitment corresponding to the \((r, c)\) entry. \
3 : // We rotate row \(r\) left by \(r\) positions, unless \(N_{\mathsf{st}} = 8\), when the last two rows are rotated by \(r + 1\). \
4 : **for** \(r \in [0..4)\) **do** \
5 : &emsp;**for** \(c \in [0..N_{\mathsf{st}})\) **do** \
6 : &emsp;&emsp;**if** \(N_{\mathsf{st}} \neq 8\) or \(r \in \{0, 1\}\) **do** \
7 : &emsp;&emsp;&emsp;\(\langle s'_{4c+r} \rangle_8^7 \leftarrow \langle s_{4 \cdot ((c+r) \bmod N_{\mathsf{st}})+r} \rangle_8^7\) \
8 : &emsp;&emsp;**else** \
9 : &emsp;&emsp;&emsp;\(\langle s'_{4c+r} \rangle_8^7 \leftarrow \langle s_{4 \cdot ((c+r+1) \bmod N_{\mathsf{st}})+r} \rangle_8^7\) \
10 : **return** \((\langle s'_0 \rangle_8^7, \ldots, \langle s'_{(N_{\mathsf{st}\text{-}\mathsf{bytes}}-1)} \rangle_8^7)\)

**Fig. 7.10:** ShiftRows on a committed \(\mathsf{state}\) .

- \(\mathsf{ZK}.\mathsf{ShiftRows}\) (Figure 7.10): This procedure applies the ShiftRows transformation to an AES/Rijndael state where the state is stored as an ordered list of bytes. Each byte is represented as a VOLE commitment in \(\mathbb{F}_{2^8}\). Internally, the state is viewed as a \(4 \times N_{\mathsf{st}}\) matrix (with \(N_{\mathsf{st}}\) columns), and the procedure rotates each row \(r\) to the left by \(r\) positions (with a slight modification when \(N_{\mathsf{st}} = 8\) such that the last two rows are rotated by \(r + 1\) positions). The output is a commitment to resulting the shifted state.

- \(\mathsf{ZK}.\mathsf{InverseShiftRows}\) (Figure 7.11): This procedure reverses the ShiftRows operation on a bit-level representation of the state. It takes as input a commitment to an \(N_{\mathsf{st}\text{-}\mathsf{bits}}\)-bit array, and reorders the bits to undo the row rotations done by the ShiftRows step. The output is a \(N_{\mathsf{st}\text{-}\mathsf{bits}}\)-bit array of VOLE commitments.

- \(\mathsf{ZK}.\mathsf{AddRoundKey}\) (Figure 7.12): This procedure implements the AddRoundKey step at the bit level. It takes as input two arrays of degree-1 VOLE commitments for the state bits and one for the round key bits, and outputs an array of VOLE commitments representing the new state after the key addition. For each index \(i\) in the range \([0, N_{\mathsf{st}\text{-}\mathsf{bits}})\),

<!-- PDF page 54 -->

**\(\mathsf{ZK}.\mathsf{InverseShiftRows}(\langle \mathtt{state}\text{-}\mathtt{bits} \rangle)\)**

**Input:** \(\mathtt{state}\text{-}\mathtt{bits} = (\langle s_0 \rangle, \ldots, \langle s_{N_{\mathsf{st}\text{-}\mathsf{bits}}-1} \rangle) \in \{0, 1\}^{N_{\mathsf{st}\text{-}\mathsf{bits}}}\), where each \(\langle s_i \rangle\) is a commitment to a bit. \
**Output:** \(\mathtt{state}\text{-}\mathtt{bits}' = (\langle s'_0 \rangle, \ldots, \langle s'_{N_{\mathsf{st}\text{-}\mathsf{bits}}-1} \rangle)\) \
1 : **for** \(r \in [0..4)\) **do** \
2 : &emsp;**for** \(c \in [0..N_{\mathsf{st}})\) **do** \
3 : &emsp;&emsp;**if** \(N_{\mathsf{st}} \neq 8\) or \(r \in \{0, 1\}\) **do** // Shift left by \(r\) columns \
4 : &emsp;&emsp;&emsp;\(i \leftarrow 4\,((c - r) \bmod N_{\mathsf{st}}) + r\) \
5 : &emsp;&emsp;**else** // Shift left by \(r + 1\) columns \
6 : &emsp;&emsp;&emsp;\(i \leftarrow 4\,((c - r - 1) \bmod N_{\mathsf{st}}) + r\) \
7 : &emsp;&emsp;\((\langle s'_{8(4c+r)} \rangle, \ldots, \langle s'_{8(4c+r)+7} \rangle) \leftarrow (\langle s_{8i} \rangle, \ldots, \langle s_{8i+7} \rangle)\) \
8 : **return** \((\langle s'_0 \rangle, \ldots, \langle s'_{N_{\mathsf{st}\text{-}\mathsf{bits}}-1} \rangle)\)

**Fig. 7.11:** Inverse of the ShiftRows operation on a bit-level \(N_{\mathsf{st}\text{-}\mathsf{bits}}\)-bit array. The procedure reverses the row rotations applied by ShiftRows.

the output is computed as:

\[
\langle o_i \rangle \leftarrow \langle s_i \rangle + \langle k_i \rangle,
\]

where the addition is performed over \(\mathbb{F}_2\) (i.e., a bitwise XOR).

- \(\mathsf{ZK}.\mathsf{AddRoundKeyBytes}\) (Figure 7.12): This procedure performs the AddRoundKey operation at the byte level. It takes as input an array of degree-7 VOLE commitments representing the state bytes and an array of VOLE commitments representing the corresponding round key bits, where the key commitments have degree 1. For each byte index \(i\) in the range \([0, N_{\mathsf{st}\text{-}\mathsf{bytes}})\), it first lifts all bits of the corresponding key indices into a byte (i.e. an element in \(\mathbb{F}_{2^8}\)). It then lifts this degree-1 VOLE commitment to a byte to a degree-7 commitment and adds it to the state byte. This yields new degree-7 commitments for the state after the key addition.

**\(\mathsf{ZK}.\mathsf{AddRoundKey}(\langle s_0 \rangle, \ldots, \langle s_{N_{\mathsf{st}\text{-}\mathsf{bits}}-1} \rangle, \langle k_0 \rangle, \ldots, \langle k_{N_{\mathsf{st}\text{-}\mathsf{bits}}-1} \rangle)\)**

**Input:** \(\langle s_i \rangle, \langle k_i \rangle\): commitments to state bits and round key bits \
**Output:** \(\langle o_i \rangle\): commitments to state bits after AddRoundKey \
1 : **for** \(i \in [0..N_{\mathsf{st}\text{-}\mathsf{bits}})\) **do** \
2 : &emsp;\(\langle o_i \rangle \leftarrow \langle s_i \rangle + \langle k_i \rangle\) \
3 : **return** \((\langle o_0 \rangle, \ldots, \langle o_{N_{\mathsf{st}\text{-}\mathsf{bits}}-1} \rangle)\)

**\(\mathsf{ZK}.\mathsf{AddRoundKeyBytes}(\langle s_0 \rangle_8^7, \ldots, \langle s_{N_{\mathsf{st}\text{-}\mathsf{bytes}}-1} \rangle_8^7, \langle k_0 \rangle, \ldots, \langle k_{N_{\mathsf{st}\text{-}\mathsf{bits}}-1} \rangle)\)**

**Input:** \(\langle s_i \rangle_8^7, \langle k_i \rangle\): commitments to state bytes, \(\langle k_i \rangle\) is an array of \(N_{\mathsf{st}\text{-}\mathsf{bits}}\) commitments to round key bits \
**Output:** \(\langle o_i \rangle_8^7\): commitments to state bytes after AddRoundKey \
1 : **for** \(i \in [0..N_{\mathsf{st}\text{-}\mathsf{bytes}})\) **do** \
2 : &emsp;\(\langle b_i \rangle_8 := \mathsf{ZK}.\mathsf{ByteCombine}(\langle k_{8 \cdot i} \rangle, \ldots, \langle k_{8 \cdot i+7} \rangle)\) \
3 : &emsp;\(\langle o_i \rangle_8^7 \leftarrow \langle s_i \rangle_8^7 + \langle b_i \rangle_8\) \
4 : **return** \((\langle o_0 \rangle_8^7, \ldots, \langle o_{N_{\mathsf{st}\text{-}\mathsf{bytes}}-1} \rangle_8^7)\)

**Fig. 7.12:** The AddRoundKey procedure XORs consecutive bits of the expanded key with the current AES/Rijndael state. AddRoundKeyBytes does the same, but where the state is packed into bytes.

<!-- PDF page 55 -->

### 7.6 Witness Extension

The \(\mathsf{FAEST}.\mathsf{ExtendWitness}\) algorithm (Figure 7.13) takes the AES key \(\mathbf{k}\), the FAEST public key \(\mathsf{pk} = (\mathbf{in}, \mathbf{out})\), and the instance parameters \(\mathtt{param}\) and \(\mathtt{param}_{\mathsf{OWF}}\), returning an extended witness \(\mathbf{w} \in \{0, 1\}^{\ell}\) for later use. It can be divided in two main steps as follows.

*Key Expansion.* It first runs the AES KeyExpansion on \(\mathbf{k}\) to get the expanded key \(\bar{\mathbf{k}}\), hence it appends the first \(N_{\mathsf{k}}\) words to \(\mathbf{w}\) as `key_bits`. For each SubWord operation (i.e. after every 4 or 6 words, depending on \(\lambda\)), the algorithm appends the 32-bit subword, denoted as `non-lin_word_bits`, Therefore, each subword uses 32 bits in the extended witness.

*Encryption Routine.* For each plaintext block \(b \in [0..\beta)\), the algorithm initializes the state as \(\mathbf{in}_b\) and performs rounds \(1, \ldots, R - 2\). It stores the state bits after ShiftRows in the even-numbered rounds \(2, 4, \ldots, R - 2\). Specifically, for each of these even rounds \(j\), it appends \(N_{\mathsf{st}\text{-}\mathsf{bits}}\) bits of column-major state to \(\mathbf{w}\), denoted by \(\mathtt{shift\_row\_bits}_j\).

The extended witness \(\mathbf{w} \in \{0, 1\}^{\ell}\) can be represented as:

\[
\mathbf{w} := \underbrace{\mathtt{key\_bits}}_{N_{\mathsf{k}} \text{ words}} \parallel \underbrace{\big(\texttt{non-lin\_word\_bits}\big)}_{S_{\mathsf{ke}}/4 \text{ non-lin words}} \parallel \Big\{ \underbrace{\big(\mathtt{shift\_row\_bits}_{2i+2}\big)}_{N_{\mathsf{st}\text{-}\mathsf{bits}}} \Big\}_{i \in [0..R/2-1)},
\]

If \(\beta = 2\), the algorithm stores `shift_row_bits` concatenated for the two encryption blocks.

### 7.7 Deriving Constraints for the Key Expansion Routine

The KeyExpCstrnts algorithm, described in Figure 7.16, derives the constraint values required for the QuickSilver proof for the AES circuit corresponding to the key expansion. All computations are performed directly on VOLE commitments. In particular, the algorithm combines the outputs of two forward/backward key schedule routines, namely KeyExpFwd (see Figure 7.14) and KeyExpBkwd (see Figure 7.15), to generate commitments to both the round keys and the corresponding inverse outputs of the \(\mathbb{F}_{2^8}\) S-boxes.

KeyExpFwd. Given a vector of VOLE-committed witness values \(\langle \boldsymbol{w} \rangle\), this algorithm computes commitments to the \(R + 1\) round keys for the encryption routine. It initializes the first \(\lambda\) committed bits (or \(N_{\mathsf{k}}\) words) of the expanded key directly from the witness values, and then, for each subsequent word, it either directly reads the corresponding values from \(\langle \boldsymbol{w} \rangle\) (when \((j \bmod N_{\mathsf{k}} = 0)\) or \((N_{\mathsf{k}} > 6\) and \(j \bmod N_{\mathsf{k}} = 4)\), i.e, when the word \(j\) corresponds to a word derived from SubWord); otherwise it computes the new word as the sum of two previous words. The resulting commitments to the round key bits are the output of the function.

KeyExpBkwd. To compute the outputs of the \(\mathbb{F}_{2^8}\) inversions (i.e., to recover the S-box inputs or outputs) during key expansion, KeyExpBkwd works entirely on VOLE commitments. It selects the appropriate portions of the expanded key \(\langle \boldsymbol{x} \rangle\) and removes the byte that was XOR-ed into the key word, using the corresponding committed key values in \(\langle \mathbf{x}_{\mathsf{key}} \rangle\), as well as subtracting the round constant when necessary. Then, it applies the inverse of the S-box’s \(\mathbb{F}_2\)-affine transformation to revert the final linear transformation, so the result matches the \(\mathbb{F}_{2^8}\) input to the S-box. To simplify writing into the output array \(\langle \boldsymbol{y} \rangle\), KeyExpBkwd iterates over the \(S_{\mathsf{ke}}\) S-boxes contained within the key expansion. However, since the relevant expanded key words (after the first \(N_{\mathsf{k}}\)) are situated at intervals of either 4 (for AES128 and AES256) or 6 (for AES192), the algorithm maintains an alternative index \(i_{\mathsf{wd}}\) which is increased after every 4 S-box by the appropriate amount (in bits). In addition, since once every four S-Box outputs (one out of every eight for AES256) have the round constant added into them, we use `rconEvry` to track how often round constants must be removed.

<!-- PDF page 56 -->

**\(\mathsf{FAEST}.\mathsf{ExtendWitness}(\mathbf{k}, \mathsf{pk}; \mathtt{param}, \mathtt{param}_{\mathsf{OWF}})\)**

**Input:** \(\mathbf{k} \in \{0, 1\}^{\lambda}\), \(\mathsf{pk} = (\mathbf{in}, \mathbf{out}) \in \{0, 1\}^{N_{\mathsf{st}\text{-}\mathsf{bits}}} \times \{0, 1\}^{N_{\mathsf{st}\text{-}\mathsf{bits}} \cdot \beta}\) \
**Output:** \(\mathbf{w} \in \{0, 1\}^{\ell}\): extended witness \
1 : // Set \(\mathsf{EM} = \mathtt{false}\) for \(\mathsf{FAEST}\) and \(\mathsf{EM} = \mathtt{true}\) for \(\mathsf{FAEST}\text{-}\mathsf{EM}\) \
2 : // Initialize empty extended witness array, eventually of length \(\ell\) \
3 : **new** \(\mathbf{w} \in \{0, 1\}^{\leq \ell}\) \
4 : // Store round keys as an array of 32-bit words \
5 : **new** \(\bar{\mathbf{k}} \in [\{0, 1\}^{32}; N_{\mathsf{st}}(R + 1)]\) \
6 : **if** \(\mathsf{EM} = \mathtt{false}\) **then** \
7 : &emsp;\(\bar{\mathbf{k}} \leftarrow \mathsf{KeyExpansion}(\mathbf{k}; \mathtt{param}_{\mathsf{OWF}})\) \
8 : &emsp;\(\mathbf{w} \leftarrow \bar{\mathbf{k}}[0..N_{\mathsf{k}} - 1]\) // Saving the first \(N_{\mathsf{k}}\) words, which contain \(\mathbf{k}\) \
9 : &emsp;\(i_{\mathsf{k}} \leftarrow N_{\mathsf{k}}\) \
10 : &emsp;**for** \(j \in [0..S_{\mathsf{ke}}/4)\) **do** \
11 : &emsp;&emsp;\(\mathbf{w} \leftarrow \mathbf{w} \Vert \bar{\mathbf{k}}[i_{\mathsf{k}}]\) // Saving the word that depends on SubWord \
12 : &emsp;&emsp;**if** \(\lambda = 192\) **then** \(i_{\mathsf{k}} \leftarrow i_{\mathsf{k}} + 6\) \
13 : &emsp;&emsp;**else** \(i_{\mathsf{k}} \leftarrow i_{\mathsf{k}} + 4\) \
14 : &emsp;\(\mathbf{in}_0 \leftarrow \mathbf{in}\) \
15 : &emsp;**if** \(\beta = 2\) **then** \(\mathbf{in}_1 \leftarrow \mathbf{in} \oplus 1\) \
16 : **else** \
17 : &emsp;\(\bar{\mathbf{k}} \leftarrow \mathsf{KeyExpansion}(\mathbf{in}; \mathtt{param}_{\mathsf{OWF}})\) // The public input is the Rijndael key \
18 : &emsp;\(\mathbf{w} \leftarrow \mathbf{k}\) // The secret key is the Rijndael message block \
19 : &emsp;\(\mathbf{in}_0 \leftarrow \mathbf{k}\) \
20 : // Encryption routine and saving witness bits \
21 : **for** \(b \in [0..\beta)\) **do** \
22 : &emsp;**new** \(\mathtt{state} \in \{0, 1\}^{N_{\mathsf{st}\text{-}\mathsf{bits}}}\) \
23 : &emsp;\(\mathtt{state} \leftarrow \mathbf{in}_b\) \
24 : &emsp;\(\mathsf{AddRoundKey}(\mathtt{state}, \bar{\mathbf{k}}[0..N_{\mathsf{st}} - 1])\) \
25 : &emsp;**for** \(j \in [1..R - 1)\) **do** // Rounds are numbered \(1, \ldots, R\) \
26 : &emsp;&emsp;Modification: no more storing of InvNorm \
27 : &emsp;&emsp;\(\mathsf{SubBytes}(\mathtt{state})\) \
28 : &emsp;&emsp;\(\mathsf{ShiftRows}(\mathtt{state})\) \
29 : &emsp;&emsp;**if** \(j \bmod 2 = 0\) **then** \
30 : &emsp;&emsp;&emsp;\(\mathbf{w} := \mathbf{w} \Vert \mathtt{state}\) // Save S-box outputs, in column-major order \
31 : &emsp;&emsp;\(\mathsf{MixColumns}(\mathtt{state})\) \
32 : &emsp;&emsp;\(\mathsf{AddRoundKey}(\mathtt{state}, \bar{\mathbf{k}}[N_{\mathsf{st}} \cdot j..N_{\mathsf{st}}(j + 1) - 1])\) // Round key \(\bar{\mathbf{k}}_j\) \
&emsp;// The final two rounds \(R - 1, R\) are evaluated by EncCstrnts and not computed here \
33 : **return** \(\mathbf{w} \in \{0, 1\}^{\ell}\)

**Fig. 7.13:** Extending the witness from the AES/Rijndael key and the input plaintext block(s).

KeyExpCstrnts. The procedure derives the \(S_{\mathsf{ke}}\) commitments corresponding to the key expansion routine’s constraints and the round keys. It first invokes \(\mathsf{KeyExpFwd}(\langle \mathbf{w} \rangle)\) to produce commitments \(\langle \mathbf{k} \rangle\) for the entire expanded key. Next, it calls \(\mathsf{KeyExpBkwd}(\langle \mathbf{w} \rangle^{\lambda..}, \langle \mathbf{k} \rangle)\) to reconstruct the intermediate S-box output.

After these forward/backward steps, KeyExpCstrnts groups the subwords into blocks of four. For each subword, it extracts 8-bit chunks from \(\langle \mathbf{k} \rangle\) or \(\langle \bar{\mathbf{w}} \rangle\) and maps them into \(\mathbb{F}_{2^\lambda}\) via \(\mathsf{ZK}.\mathsf{ByteCombine}\). It also applies SquareAndCombine to obtain their squares in \(\mathbb{F}_{2^\lambda}\). Finally, for each subword it generates two degree-2 VOLE constraint commitments, of the

<!-- PDF page 57 -->

\(\mathsf{FAEST}.\mathsf{KeyExpFwd}(\langle w_0 \rangle, \ldots, \langle w_{\ell_{\mathsf{ke}}-1} \rangle; \mathtt{param}, \mathtt{param}_{\mathsf{OWF}})\)

Input: \(\langle w_i \rangle\): VOLE commitment to the \(i\)-th extended witness bit \
Output: \(\langle \mathbf{y} \rangle = (\langle y_0 \rangle, \ldots, \langle y_{(R+1)\cdot 128-1} \rangle)\): VOLE commitments to the round keys \
1: **for** \(i \in [0..\lambda)\) **do** \
2: &emsp;\(\langle y_i \rangle \leftarrow \langle w_i \rangle\) // First \(N_{\mathsf{k}}\) words \
3: \(i_{\mathsf{wd}} \leftarrow \lambda\) // Index to read words from \(\boldsymbol{x}\) \
4: **for** \(j \in [N_{\mathsf{k}}..4(R+1))\) **do** // Remaining key words, \(R+1\) round keys, 4 words each \
5: &emsp;**if** \(j \bmod N_{\mathsf{k}} = 0\) **or** (\(N_{\mathsf{k}} > 6\) **and** \(j \bmod N_{\mathsf{k}} = 4\)) \
6: &emsp;&emsp;\(\langle y_{32j} \rangle, \ldots, \langle y_{32j+31} \rangle \leftarrow \langle w_{i_{\mathsf{wd}}} \rangle, \ldots, \langle w_{i_{\mathsf{wd}}+31} \rangle\) // Selecting expanded key word bits \
7: &emsp;&emsp;\(i_{\mathsf{wd}} \leftarrow i_{\mathsf{wd}} + 32\) \
8: &emsp;**else** \
9: &emsp;&emsp;**for** \(i \in [0..32)\) **do** \
10: &emsp;&emsp;&emsp;\(\langle y_{32j+i} \rangle \leftarrow \langle y_{32(j-N_{\mathsf{k}})+i} \rangle + \langle y_{32(j-1)+i} \rangle\) \
11: **return** \(\langle \mathbf{y} \rangle\), where \(\mathbf{y} \in \mathbb{F}_2^{(R+1)\cdot 128}\)

**Fig. 7.14:** Transforming witness or VOLE values into AES round keys.

form

\[
\hat{k}^2 \cdot \hat{w} - \hat{k} = 0 \quad \text{and} \quad \hat{k} \cdot \hat{w}^2 - \hat{w} = 0,
\]

where \(\hat{k}\) and \(\hat{w}\) are the combined elements in \(\mathbb{F}_{2^\lambda}\). These constraints encode that \(\hat{k}\) is indeed the inverse of \(\hat{w}\). Hence, if all such constraints are satisfied, the final commitments are effectively commitments to zero.

### 7.8 Deriving Constraints for the Encryption Routine

ZK.EncCstrnts *( Figure 7.17).* This procedure generates the constraint vector \(\big\{\langle z_k \rangle\big\}_{k=0}^{S_{\mathsf{enc}}-1}\) needed by the ZK.OWFProve algorithm to show correctness of the AES (or Rijndael) encryption. Below is an overview of how it works.

*Inputs and Outputs.* The algorithm takes as input: commitments \(\langle \mathbf{in} \rangle, \langle \mathbf{out} \rangle\) to the initial and final AES/Rijndael state, each in \(\{0,1\}^{N_{\mathsf{st\text{-}bits}}}\); a commitment \(\langle \mathbf{w} \rangle\) to the extended witness (length \(\ell_{\mathsf{enc}}\) bits); commitments \(\langle \mathbf{k}_i \rangle\) to the round keys, for \(i = 0, \ldots, R\). It returns a list of QuickSilver constraints \(\big\{\langle z_0 \rangle, \ldots, \langle z_{S_{\mathsf{enc}}-1} \rangle\big\}\), that must evaluate to zero if the witness and ciphertext are consistent with a valid encryption.

*Overall Structure.* First, EncCstrnts calls \(\mathsf{ZK}.\mathsf{AddRoundKey}(\langle \mathbf{in} \rangle, \langle \mathbf{k}_0 \rangle)\), preparing the initial state for the main AES loop. Then it iterates over \(r = 0, 1, \ldots, R/2 - 1\). Each iteration handles two consecutive rounds \((2r+1)\) and \((2r+2)\), as follows:

1. *Forward computation of the S-Box in round* \(2r+1\)*.* Using the bitwise commitments to the state, the algorithm evaluates the AES S-Box using ZK.SBoxEval, combining the non-linear and linear steps. This outputs commitments to bytes of degree 7.
2. *Forward computation of round* \(2r+1\)*.* The algorithm applies ShiftRows, MixColumns, and AddRoundKey with \(\langle \mathbf{k}_{2r+1} \rangle\). The resulting byte commitments are commitments to the S-Box inputs of round \(2r+2\).
3. *Backward reconstruction of round* \(2r+2\)*.* If \(2r+2\) is not the final iteration, the state after ShiftRows in round \(2r+2\) is obtained from the extended witness; otherwise it is reconstructed from \(\mathbf{out}\). The algorithm applies InverseShiftRows, followed by ZK.InverseSBoxEval. The latter first applies ZK.InverseAffine and then evaluates inversion by multiplying the conjugates.

<!-- PDF page 58 -->

\(\mathsf{FAEST}.\mathsf{KeyExpBkwd}(\langle \mathbf{x} \rangle, \langle \mathbf{x}_{\mathsf{key}} \rangle, ; \mathtt{param}, \mathtt{param}_{\mathsf{OWF}})\)

Input: VOLE-committed extended witness bits \(\{\langle \mathbf{x}[i] \rangle\}_{i=0}^{8S_{\mathsf{ke}}-1}\) and round keys \(\{\langle \mathbf{x}_{\mathsf{key}}[i] \rangle\}_{i=0}^{(R+1)\cdot 128-1}\) \
Output: \(\{\langle \mathbf{y}[i] \rangle\}_{i=0}^{8S_{\mathsf{ke}}-1}\): committed bits of the key schedule \(\mathbb{F}_{2^8}\) inversion outputs \
1: **new** \(\langle \mathbf{y} \rangle\), where \(\mathbf{y} \in \mathbb{F}_2^{8S_{\mathsf{ke}}}\) // The output array \
2: **new** \(\langle \tilde{\mathbf{x}} \rangle\), where \(\tilde{\mathbf{x}} \in \mathbb{F}_2^8\) // Temporary storage \
3: \(i_{\mathsf{wd}} := 0\) // Index to read words from \(\boldsymbol{x_k}\) \
4: \(\mathtt{rconEvry} := 4 \left\lfloor \frac{\lambda}{128} \right\rfloor\) // Period of round constant removal \
5: **for** \(j \in [0..S_{\mathsf{ke}})\) **do** // Iterating S-box-wise \
6: &emsp;**for** \(i \in [0..8)\) **do** // Removing XOR-ed byte \
7: &emsp;&emsp;\(\langle \tilde{\mathbf{x}}[i] \rangle \leftarrow \langle \mathbf{x}[8j+i] \rangle + \langle \mathbf{x}_{\mathsf{key}}[i_{\mathsf{wd}} + 8(j \bmod 4) + i] \rangle\) \
8: &emsp;&emsp;**if** \(j \bmod \mathtt{rconEvry} = \mathtt{0}\) **then** \
9: &emsp;&emsp;&emsp;// \(\mathtt{Rcon}[\mathtt{k}][i]\) is \(i\)-th bit of \(k\)-th round constant (cf. Table 4.1) \
10: &emsp;&emsp;&emsp;\(\langle \tilde{\mathbf{x}}[i] \rangle \leftarrow \langle \tilde{\mathbf{x}}[i] \rangle + \mathtt{Rcon}[\lfloor \mathtt{j}/\mathtt{rconEvry} \rfloor][i]\) \
11: &emsp;\(\langle \mathbf{y}[8j..8j+7] \rangle \leftarrow \mathsf{InverseAffine}(\langle \tilde{\mathbf{x}} \rangle; 1)\) // Storing the affine layer inverse \
12: &emsp;**if** \(j \bmod 4 = 3\) **then** // Move \(i_{\mathsf{wd}}\) every 4 S-boxes \
13: &emsp;&emsp;**if** \(\lambda = 192\) **then** \(i_{\mathsf{wd}} := i_{\mathsf{wd}} + 192\) \
14: &emsp;&emsp;**else** \(i_{\mathsf{wd}} := i_{\mathsf{wd}} + 128\) \
15: **return** \(\langle \mathbf{y} \rangle\)

**Fig. 7.15:** Transforming VOLE-committed extended witness for the key schedule into \(\mathbb{F}_{2^8}\)-inverse outputs.

4. *Checking equality of the forward and backward evaluations.* For every byte \(i\), the algorithm defines \(\langle z_{r \cdot N_{\mathsf{st\text{-}bytes}}+i} \rangle_8^7\) as the difference between the forward S-Box input for round \(2r+2\) and the corresponding backward reconstruction.
5. *Next-round state.* Except in the final iteration, the procedure applies BitwiseMixColumns and AddRoundKey with \(\langle \mathbf{k}_{2r+2} \rangle\) to the saved round-\(2r\!+\!2\) state. This produces the committed S-Box inputs for round \(2r+3\).

<!-- PDF page 59 -->

\(\mathsf{FAEST}.\mathsf{KeyExpCstrnts}(\langle \mathbf{w} \rangle \,; \mathtt{param}, \mathtt{param}_{\mathsf{OWF}})\)

Input: Commitment to witness \(\mathbf{w} \in \{0,1\}^{\ell_{\mathsf{ke}}}\) \
Output: \(\langle \boldsymbol{z} \rangle_8^2\): constraint vector \(\boldsymbol{z} \in \mathbb{F}_{2^\lambda}^{2S_{\mathsf{ke}}}\), \(\langle \mathbf{k} \rangle\): committed round keys \(\mathbf{k} \in \mathbb{F}_2^{(R+1)\cdot 128}\) \
1: \(\langle \mathbf{k} \rangle \leftarrow \mathsf{KeyExpFwd}\big(\langle \mathbf{w} \rangle; \mathtt{param}, \mathtt{param}_{\mathsf{OWF}}\big)\) // Expanded key bits \
2: \(\langle \bar{\mathbf{w}} \rangle \leftarrow \mathsf{KeyExpBkwd}\big(\langle \mathbf{w}[\lambda..] \rangle, \langle \mathbf{k} \rangle; \mathtt{param}, \mathtt{param}_{\mathsf{OWF}}\big)\) // Inverse output bits \
3: &emsp;// In input \(\boldsymbol{w}[\lambda..]\) means: skip the first \(\lambda\) bits \
4: &emsp;// Setup index for reading every 4 S-boxes: \
5: \(i_{\mathsf{wd}} := 32 \cdot (N_{\mathsf{k}} - 1)\) \
6: \(\mathtt{doRotWord} := \mathtt{True}\) // Used for AES256 (rotword toggling). \
7: **for** \(j \in [\,0..S_{\mathsf{ke}}/4)\) **do** \
8: &emsp;**new** \(\langle \hat{\boldsymbol{k}} \rangle_8, \langle \hat{\boldsymbol{k}}_{\mathsf{sq}} \rangle_8, \langle \hat{\boldsymbol{w}} \rangle_8, \langle \hat{\boldsymbol{w}}_{\mathsf{sq}} \rangle_8\), each a commitment to vector in \(\mathbb{F}_{2^\lambda}^4\) \
9: &emsp;**for** \(r \in [\,0..3]\) **do** \
10: &emsp;&emsp;\(r' \leftarrow r\) \
11: &emsp;&emsp;**if** \(\mathtt{doRotWord}\) **then** \(r' \leftarrow (r+3) \bmod 4\) \
12: &emsp;&emsp;\(\langle \hat{\boldsymbol{k}}[r'] \rangle_8 \leftarrow \mathsf{ZK}.\mathsf{ByteCombine}\big(\langle \mathbf{k}[\,i_{\mathsf{wd}} + 8r \,..\, i_{\mathsf{wd}} + 8r + 7] \rangle,\ \lambda\big)\) \
13: &emsp;&emsp;\(\langle \hat{\boldsymbol{k}}_{\mathsf{sq}}[r'] \rangle_8 \leftarrow \mathsf{SquareAndCombine}\big(\langle \mathbf{k}[\,i_{\mathsf{wd}} + 8r \,..\, i_{\mathsf{wd}} + 8r + 7] \rangle,\ \lambda\big)\) \
14: &emsp;&emsp;\(\langle \hat{\boldsymbol{w}}[\,r] \rangle_8 \leftarrow \mathsf{ZK}.\mathsf{ByteCombine}\big(\langle \bar{\mathbf{w}}[\,32j + 8r \,..\, 32j + 8r + 7] \rangle,\ \lambda\big)\) \
15: &emsp;&emsp;\(\langle \hat{\boldsymbol{w}}_{\mathsf{sq}}[\,r] \rangle_8 \leftarrow \mathsf{SquareAndCombine}\big(\langle \bar{\mathbf{w}}[\,32j + 8r \,..\, 32j + 8r + 7] \rangle,\ \lambda\big)\) \
16: &emsp;**if** \((\lambda = 256)\) **then** \(\mathtt{doRotWord} \leftarrow \neg \mathtt{doRotWord}\) \
17: &emsp;**for** \(r \in [\,0..3]\) **do** \
18: &emsp;&emsp;// \(z\)’s are always commitments to zero, so signer need not compute degree-2 coefficients \
19: &emsp;&emsp;\(\langle z_{8j+2r} \rangle_8^2 \leftarrow \langle \hat{\boldsymbol{k}}_{\mathsf{sq}}[r] \rangle_8 \cdot \langle \hat{\boldsymbol{w}}[r] \rangle_8 - \langle \hat{\boldsymbol{k}}[r] \rangle_8\) \
20: &emsp;&emsp;\(\langle z_{8j+2r+1} \rangle_8^2 \leftarrow \langle \hat{\boldsymbol{k}}[r] \rangle_8 \cdot \langle \hat{\boldsymbol{w}}_{\mathsf{sq}}[r] \rangle_8 - \langle \hat{\boldsymbol{w}}[r] \rangle_8\) \
21: &emsp;**if** \((\lambda = 192)\) **then** \(i_{\mathsf{wd}} \leftarrow i_{\mathsf{wd}} + 192\) **else** \(i_{\mathsf{wd}} \leftarrow i_{\mathsf{wd}} + 128\) \
22: **return** \((\langle z_0 \rangle_8^2, \ldots, \langle z_{2S_{\mathsf{ke}}-1} \rangle_8^2, \langle \mathbf{k} \rangle)\)

**Fig. 7.16:** Deriving the \(2S_{\mathsf{ke}}\) constraints for the AES\(\lambda\) key expansion routine.

<!-- PDF page 60 -->

\(\mathsf{ZK}.\mathsf{EncCstrnts}(\langle \mathbf{in} \rangle, \langle \mathbf{out} \rangle, \langle \mathbf{w} \rangle, \langle \mathbf{k}_0 \rangle, \ldots, \langle \mathbf{k}_R \rangle; \mathtt{param}, \mathtt{param}_{\mathsf{OWF}})\)

Input: Commitments to \(\mathbf{in} \in \mathbb{F}_2^{N_{\mathsf{st\text{-}bits}}}, \mathbf{out} \in \mathbb{F}_2^{N_{\mathsf{st\text{-}bits}}}\), \(\mathbf{w} \in \mathbb{F}_2^{\ell_{\mathsf{enc}}}\) and round keys \(\mathbf{k}_i \in \mathbb{F}_2^{N_{\mathsf{st\text{-}bits}}}\) \
Output: \(\langle z_0 \rangle_8^7, \ldots, \langle z_{S_{\mathsf{enc}}/2-1} \rangle_8^7\) \
1: \(\langle \mathtt{state}\text{-}\mathtt{bits} \rangle \leftarrow \mathsf{ZK}.\mathsf{AddRoundKey}(\langle \mathbf{in} \rangle, \langle \mathbf{k}_0 \rangle)\) // Input and output in bits \
2: **for** \(r \in [0..R/2)\) **do** \
3: NEW: no more evaluation on squared S-Box output \
4: &emsp;\(\langle st \rangle_8^7 := \mathsf{ZK}.\mathsf{SBoxEval}(\langle \mathtt{state}\text{-}\mathtt{bits} \rangle)\) \
5: &emsp;\(\langle st \rangle_8^7 := \mathsf{ZK}.\mathsf{ShiftRows}(\langle st \rangle_8^7)\) \
6: &emsp;\(\langle st \rangle_8^7 := \mathsf{ZK}.\mathsf{MixColumns}(\langle st \rangle_8^7)\) \
7: &emsp;\(\langle st \rangle_8^7 := \mathsf{ZK}.\mathsf{AddRoundKeyBytes}(\langle st \rangle_8^7, \langle \mathbf{k}_{2r+1} \rangle)\) // round \(2r+2\) S-box inputs \
8: &emsp;// Now go backwards to get S-box outputs for round \(2r+2\) \
9: &emsp;// Now go backwards to get S-box outputs for round \(2r+1\) \
10: &emsp;**if** \(r = \frac{R}{2} - 1\) **then** \
11: &emsp;&emsp;\(\langle \tilde{\mathbf{s}} \rangle := \mathsf{ZK}.\mathsf{AddRoundKey}(\langle \mathbf{out} \rangle, \langle \mathbf{k}_R \rangle)\) \
12: &emsp;**else** \
13: &emsp;&emsp;// Extract the bits corresponding to ShiftRows output from the extended witness \
14: &emsp;&emsp;\(\langle \tilde{\mathbf{s}} \rangle := \big(\langle \mathbf{w}[N_{\mathsf{st\text{-}bits}} \cdot r] \rangle, \ldots, \langle \mathbf{w}[N_{\mathsf{st\text{-}bits}} \cdot (r+1) - 1] \rangle\big)\) \
15: &emsp;\(\langle \mathbf{s}'' \rangle := \mathsf{ZK}.\mathsf{InverseShiftRows}(\langle \tilde{\mathbf{s}} \rangle)\) // Computed bit-wise \
16: &emsp;\(\langle \mathbf{b} \rangle_8^7 := \mathsf{ZK}.\mathsf{InverseSBoxEval}(\langle \mathbf{s}'' \rangle)\) \
17: &emsp;**for** \(i \in [0..N_{\mathsf{st\text{-}bytes}})\) **do** \
18: &emsp;&emsp;// Check computed S-Box input against output from round eval \
19: &emsp;&emsp;\(\langle z_{r \cdot N_{\mathsf{st\text{-}bytes}}+i} \rangle_8^7 := \langle \boldsymbol{b}_i \rangle_8^7\) - \(\langle st_i \rangle_8^7\) \
20: &emsp;// Go forwards to compute the next round’s state \
21: &emsp;**if** \(r \neq \frac{R}{2} - 1\) **then** \
22: &emsp;&emsp;\(\langle \mathtt{state}\text{-}\mathtt{bits} \rangle := \mathsf{ZK}.\mathsf{BitwiseMixColumns}(\langle \tilde{\mathbf{s}} \rangle)\) \
23: &emsp;&emsp;\(\langle \mathtt{state}\text{-}\mathtt{bits} \rangle := \mathsf{ZK}.\mathsf{AddRoundKey}(\langle \mathtt{state}\text{-}\mathtt{bits} \rangle, \langle \mathbf{k}_{2r+2} \rangle)\) \
24: **return** \((\langle z_0 \rangle_8^7, \ldots, \langle z_{S_{\mathsf{enc}}/2-1} \rangle_8^7)\)

**Fig. 7.17:** Deriving the constraints for the encryption routine

<!-- PDF page 61 -->

\(\mathsf{ZK}.\mathsf{OWFConstraints}(\langle \mathbf{w} \rangle, \mathsf{pk}; \mathtt{param}, \mathtt{param}_{\mathsf{OWF}})\)

&emsp;NEW: now raises to higher degree than 3, checks that witness consists of bits. \
Input: Committed witness \(\mathbf{w} \in \mathbb{F}_2^{\ell}\) \
Output: Committed constraints \(\langle \boldsymbol{z} \rangle_\lambda^{d_{\mathsf{zk}}}\), for \(\boldsymbol{z} \in \mathbb{F}_{2^\lambda}^{C-\ell}\) (will check that \(\boldsymbol{z} = 0\)) \
1: Parse \(\mathsf{pk} = (\mathbf{x}, \mathbf{y}) \in \{0,1\}^{N_{\mathsf{st\text{-}bits}}} \times \{0,1\}^{N_{\mathsf{st\text{-}bits}}\beta}\) \
2: // Allocate space for constraint commitments \
3: **new** \(\langle \boldsymbol{z} \rangle_\lambda^{d_{\mathsf{zk}}}\), \(\boldsymbol{z} \in \mathbb{F}_{2^\lambda}^{\le C-\ell}\) \
4: // constraint to reduce keyspace by 1 bit \
5: \(\langle \boldsymbol{z} \rangle_\lambda^{d_{\mathsf{zk}}} := \langle \boldsymbol{z} \rangle_\lambda^{d_{\mathsf{zk}}} \parallel \mathsf{DegLift}(\langle \mathbf{w}[0] \rangle \cdot \langle \mathbf{w}[1] \rangle; d_{\mathsf{zk}} - 2)\) \
6: // Define committed \(\mathbf{in}, \mathbf{out}\) for EM compatibility \
7: **if** \(\mathsf{EM} = \mathtt{true}\) **then** \
8: &emsp;\((\mathbf{k}_0, \ldots, \mathbf{k}_R) \leftarrow \mathsf{KeyExpansion}(\mathbf{x}; \mathtt{param}_{\mathsf{OWF}})\) // \(32N_{\mathsf{st}}\)-bit round key \(\mathbf{k}_i\) \
9: &emsp;\((\langle \mathbf{k}_0 \rangle, \ldots, \langle \mathbf{k}_R \rangle) \leftarrow \mathsf{ConstantToVOLE}(\mathbf{k}_0, \ldots, \mathbf{k}_R)\) \
10: &emsp;\(\langle \mathbf{in} \rangle \leftarrow \langle \mathbf{w}[0..\lambda) \rangle\) // Rijndael message block from secret key \
11: &emsp;\(\langle \mathbf{out}_0 \rangle \leftarrow \langle \mathbf{w}[0..\lambda) \rangle + \mathsf{ConstantToVOLE}(\mathbf{y})\) // Rijndael output block from public key \
12: **else** \
13: &emsp;\(\langle \mathbf{in} \rangle := \mathsf{ConstantToVOLE}(\mathbf{x})\) // convert each bit separately \
14: &emsp;\(\langle \mathbf{out}_0 \rangle \leftarrow \mathsf{ConstantToVOLE}(\mathbf{y}[0..127])\) \
15: &emsp;**if** \(\beta = 2\) **then** \(\langle \mathbf{out}_1 \rangle := \mathsf{ConstantToVOLE}(\mathbf{y}[128..255])\) \
16: &emsp;\((\langle \tilde{\boldsymbol{z}} \rangle_8^2, \langle \mathbf{k} \rangle) := \mathsf{FAEST}.\mathsf{KeyExpCstrnts}(\langle \mathbf{w}[0..\ell_{\mathsf{ke}}) \rangle; \mathtt{param}, \mathtt{param}_{\mathsf{OWF}})\) \
17: &emsp;\(\langle \boldsymbol{z} \rangle_\lambda^{d_{\mathsf{zk}}} := \langle \boldsymbol{z} \rangle_\lambda^{d_{\mathsf{zk}}} \parallel \mathsf{DegLift}(\langle \tilde{\boldsymbol{z}} \rangle_8^2; d_{\mathsf{zk}} - 2)\) // Saving constraints \
18: **for** \(b \in [0..\beta)\) **do** \
19: &emsp;\(\langle \tilde{\mathbf{w}} \rangle := \langle \mathbf{w}[\ell_{\mathsf{ke}} + b\ell_{\mathsf{enc}}..\ell_{\mathsf{ke}} + (b+1)\ell_{\mathsf{enc}} - 1] \rangle\) // Selecting encryption bits \
20: &emsp;**if** \(b = 1\) **then** \(\langle \mathbf{in}[0] \rangle \leftarrow \langle \mathbf{in}[0] \rangle + \mathsf{ConstantToVOLE}(1)\) \
21: &emsp;\(\langle \tilde{\boldsymbol{z}} \rangle_8^{d_{\mathsf{zk}}} := \mathsf{ZK}.\mathsf{EncCstrnts}(\langle \mathbf{in} \rangle, \langle \mathbf{out}_b \rangle, \langle \tilde{\mathbf{w}} \rangle, \langle \mathbf{k}_0 \rangle, \ldots, \langle \mathbf{k}_R \rangle; \mathtt{param}, \mathtt{param}_{\mathsf{OWF}})\) \
22: &emsp;\(\langle \boldsymbol{z} \rangle_\lambda^{d_{\mathsf{zk}}} := \langle \boldsymbol{z} \rangle_\lambda^{d_{\mathsf{zk}}} \parallel \langle \tilde{\boldsymbol{z}} \rangle_8^{d_{\mathsf{zk}}}\) // Appending values \
23: **return** \(\langle \boldsymbol{z} \rangle_\lambda^{d_{\mathsf{zk}}}\)

**Fig. 7.18:** Proof of one-way function constraints

### 7.9 Complete OWF Constraints

This section describes the remaining steps needed to prove with QuickSilver ZK proof system that \(\mathsf{pk} = (\mathbf{x}, \mathbf{y})\) is the image of the secret key \(\mathbf{w}\) under the AES/Rjiandael-based one-way function. We have three algorithms:

1. The main OWFConstraints algorithm that combines both key-schedule and encryption constraints.
2. The signer-side procedure OWFProve.
3. The verifier-side procedure OWFVerify.

\(\mathsf{ZK}.\mathsf{OWFConstraints}(\langle \mathbf{w} \rangle, \mathsf{pk})\) *(Figure 7.18).* This is the main algorithm that combines all sub-constraints, from key-schedule and encryption. Concretely:

1. It parses \(\mathsf{pk} = (\mathbf{x}, \mathbf{y})\) and allocates a new \(\langle \boldsymbol{z} \rangle_\lambda^{d_{\mathsf{zk}}}\) for the accumulated constraints.
2. It first appends a small keyspace-reduction constraint \(\langle \mathbf{w}[0] \rangle \times \langle \mathbf{w}[1] \rangle\) and uses DegLift to ensure that the constraint has the correct degree \(d_{\mathsf{zk}}\).
3. If \(\mathsf{EM} = \mathtt{true}\), it interprets \(\mathbf{x}\) as an AES/Rijandael key, runs KeyExpansion, and then sets \(\langle \mathbf{k} \rangle\),\(\langle \mathbf{in} \rangle, \langle \mathbf{out}_0 \rangle\) accordingly. Otherwise, it calls \(\mathsf{ConstantToVOLE}(\mathbf{x})\) to get a

<!-- PDF page 62 -->

bitwise-committed input block \(\langle \mathbf{in} \rangle\) and similarly for \(\mathbf{y}[0..127]\). For the key schedule, it calls \(\mathsf{KeyExpCstrnts}\big(\langle \mathbf{w} \rangle\big)\), obtaining both round-key commitments \(\langle \mathbf{k} \rangle\) and a degree-2 constraint vector \(\langle \tilde{\boldsymbol{z}} \rangle_\lambda^{d_{\mathsf{zk}}}\). This is appended to the main buffer by calling DegLift.

4. For each encryption block \(b \in \{0,1\}\) (depending on \(\beta\)), it extracts the portion of \(\langle \mathbf{w} \rangle\) dedicated to that block’s encryption bits, possibly flips the first plaintext bit if \(b = 1\) (xor with 1), and calls \(\mathsf{EncCstrnts}(\langle \mathbf{in} \rangle, \langle \mathbf{out}_b \rangle, \ldots)\) to produce the final encryption constraints. These are all collected and appended into the same \(\langle \boldsymbol{z} \rangle_\lambda^{d_{\mathsf{zk}}}\).
5. Finally, the algorithm returns \(\langle \tilde{\boldsymbol{z}} \rangle_8^2\).

ZK.OWFProve, ZK.OWFVerify *(Figure 7.19).* The first procedure, ZK.OWFProve, described the signer’s algorithm:

1. It converts each bit \(\mathbf{w}[i]\) into a VOLE-based commitment \(\langle \mathbf{w}[i] \rangle\), using \(\mathbf{V}\) for the tags. The VOLE commitments \((\bar{\mathbf{u}}_j, \bar{\mathbf{v}}_j)_{j \in [0..d_{\mathsf{zk}}-1)}\) are treated as masks and will be used during the hashing step later.
2. For each of the \(\ell\) witness bits \(\langle \mathbf{w}[i] \rangle\), it adds a constraint \(\langle \mathbf{w}[i] \rangle \cdot (1 - \langle \mathbf{w}[i] \rangle) = 0\) using a multiplication, and lifts the resulting constraint to degree \(d_{\mathsf{zk}}\) using DegLift. \
   This check ensures that, in the CRT-based commitment of Section 6, a malicious signer only commits to witness elements that are *bits*.
3. Then, it invokes \(\mathsf{OWFConstraints}(\langle \mathbf{w} \rangle, \mathsf{pk})\), which returns a vector of polynomials of degree \(\le d_{\mathsf{zk}}\). These polynomials are appended to those of the bit check.
4. The polynomials returned by the bit-check and by OWFConstraints are then parsed as \(d_{\mathsf{zk}}\) \(\mathbb{F}_{2^\lambda}^{C}\) vectors \(\boldsymbol{a}_0, \ldots, \boldsymbol{a}_{d_{\mathsf{zk}}-1}\), where \(C\) is from Table 3.3.
5. Finally, it generates the QuickSilver response \(\tilde{a}_0, \ldots, \tilde{a}_{d_{\mathsf{zk}}-1}\) by hashing \(\boldsymbol{a}_j \Vert (\text{masks})\) with \(\mathsf{chall}_2\). The values \(\tilde{a}_0, \ldots, \tilde{a}_{d_{\mathsf{zk}}-1}\) are then returned as the final proof message.

The algorithm OWFVerify is the corresponding verifier procedure. It reconstructs the commitments values \(\langle \mathbf{w}[i] \rangle\) from \(\mathbf{d}[i]\) and \(\mathbf{Q}\) and the hash mask \(q^*\) from \((\bar{\mathbf{q}}_j)_{j \in [0..d_{\mathsf{zk}}-1)}\). It first computes the constraints \(\langle \boldsymbol{z} \rangle_\lambda^{d_{\mathsf{zk}}}\) based on the bit-check and using the function \(\mathsf{OWFConstraints}(\langle \mathbf{w} \rangle, \mathsf{pk})\), and then checks consistency of the QuickSilver hash with the prover’s \(\tilde{a}_1, \ldots, \tilde{a}_{d_{\mathsf{zk}}-1}\). In particular, it computes \(\tilde{q} = \mathsf{ZKHash}(\mathsf{chall}_2, \boldsymbol{b} \Vert q^*)\) using the mask \(q^*\) and constraint vectors \(\boldsymbol{b}\) derived from the commitment polynomials \(\boldsymbol{z}\) derived as in OWFProve. Then it returns \(\tilde{q} - \sum_{j=1}^{d_{\mathsf{zk}}-1} \tilde{a}_j \varDelta^j\). If the proof is correct, this final expression should be the same as \(\tilde{a}_0\).

<!-- PDF page 63 -->

\(\mathsf{ZK}.\mathsf{OWFProve}(\mathbf{w}, \mathbf{V}, (\bar{\mathbf{u}}_j, \bar{\mathbf{v}}_j)_{j \in [0..d_{\mathsf{zk}}-1)}, \mathsf{pk}, \mathsf{chall}_2; \mathtt{param}, \mathtt{param}_{\mathsf{OWF}})\)

Input: \(\mathbf{w} \in \{0,1\}^{\ell}\),\(\mathbf{V} \in \mathbb{F}_{2^\lambda}^{\ell}\), \((\bar{\mathbf{u}}_j, \bar{\mathbf{v}}_j) \in \mathbb{F}_{2^\lambda} \times \mathbb{F}_{2^\lambda}\) for \(j \in [0..d_{\mathsf{zk}} - 1)\) \
Output: \((\tilde{a}_0, \ldots, \tilde{a}_{d_{\mathsf{zk}}-1}) \in \mathbb{F}_{2^\lambda}^{d_{\mathsf{zk}}}\) \
1: // Construct the degree-1 commitments to the witness bits \
2: **for** \(i \in [0..\ell)\) **do** \
3: &emsp;Let \(\langle \mathbf{w}[i] \rangle := (\mathbf{V}[i], \mathbf{w}[i])\) // \(\rho_{\mathbf{w}[i]}(X) = \mathbf{V}[i] + \mathbf{w}[i]X\) \
4: // Compute the degree-\(d_{\mathsf{zk}}\) zero constraints \
5: // Polynomial \(\boldsymbol{a}_0 + \boldsymbol{a}_1 X + \cdots + \boldsymbol{a}_{d_{\mathsf{zk}}-1} X^{d_{\mathsf{zk}}-1} + \boldsymbol{z} X^{d_{\mathsf{zk}}}\), where \(\boldsymbol{z} = 0\) \
6: // Allocate space for the constraint commitments \
7: **new** \(\langle \boldsymbol{z} \rangle_\lambda^{d_{\mathsf{zk}}}\), \(\boldsymbol{z} \in \mathbb{F}_{2^\lambda}^{C}\) // \(C = \ell + C_{\mathsf{owf}}\), see Table 3.3 \
8: // Check that each \(\langle \mathbf{w}[i] \rangle\) is a bit \
9: \(\langle \boldsymbol{z}[0..\ell) \rangle_\lambda^{d_{\mathsf{zk}}} := \big(\mathsf{DegLift}(\langle \mathbf{w}[i] \rangle \cdot (\mathsf{ConstantToVOLE}(1) - \langle \mathbf{w}[i] \rangle); d_{\mathsf{zk}} - 2)\big)_{i \in [0..\ell)}\) \
10: // Now check OWF constraints \
11: \(\langle \boldsymbol{z}[\ell..C) \rangle_\lambda^{d_{\mathsf{zk}}} := \mathsf{OWFConstraints}(\langle \mathbf{w} \rangle, \mathsf{pk})\) \
12: Parse \(\langle \boldsymbol{z} \rangle_\lambda^{d_{\mathsf{zk}}}\) as \((\boldsymbol{a}_0, \ldots, \boldsymbol{a}_{d_{\mathsf{zk}}-1}) \in (\mathbb{F}_{2^\lambda}^{C})^{d_{\mathsf{zk}}}\) \
13: // Use the first \(d_{\mathsf{zk}} - 1\) CRT-generated field VOLE masks \
14: // The final four masks are reserved for the VOLE consistency check \
15: \(\tilde{a}_0 := \mathsf{ZKHash}(\mathsf{chall}_2, (\boldsymbol{a}_0 \Vert \bar{\mathbf{v}}_0))\) \
16: **for** \(j \in [1..d_{\mathsf{zk}} - 2]\) **do** \
17: &emsp;\(\tilde{a}_j := \mathsf{ZKHash}(\mathsf{chall}_2, (\boldsymbol{a}_j \Vert \bar{\mathbf{u}}_{j-1} + \bar{\mathbf{v}}_j))\) \
18: \(\tilde{a}_{d_{\mathsf{zk}}-1} := \mathsf{ZKHash}(\mathsf{chall}_2, (\boldsymbol{a}_{d_{\mathsf{zk}}-1} \Vert \bar{\mathbf{u}}_{d_{\mathsf{zk}}-2}))\) \
19: **return** \((\tilde{a}_0, \ldots, \tilde{a}_{d_{\mathsf{zk}}-1})\)

\(\mathsf{ZK}.\mathsf{OWFVerify}(\mathbf{d}, \mathbf{Q}, (\bar{\mathbf{q}}_j)_{j \in [0..d_{\mathsf{zk}}-1)}, \mathsf{pk}, \mathsf{chall}_2, \varDelta, \tilde{a}_1, \ldots, \tilde{a}_{d_{\mathsf{zk}}-1}; \mathtt{param}, \mathtt{param}_{\mathsf{OWF}})\)

Input: \(\mathbf{d} \in \{0,1\}^{\ell}\), \(\mathbf{Q} \in \mathbb{F}_{2^\lambda}^{\ell}\), \((\bar{\mathbf{q}}_j)_{j \in [0..d_{\mathsf{zk}}-1)} \in \mathbb{F}_{2^\lambda}^{d_{\mathsf{zk}}-1}\), \(\varDelta \in \mathbb{F}_{2^\lambda}\), and \(\tilde{a}_1, \ldots, \tilde{a}_{d_{\mathsf{zk}}-1} \in \mathbb{F}_{2^\lambda}\) \
Output: \(\tilde{a}_0 \in \mathbb{F}_{2^\lambda}\) \
1: // Construct the verifier-side degree-1 commitments to the witness bits \
2: **for** \(i \in [0..\ell)\) **do** \
3: &emsp;Let \(\langle \mathbf{w}[i] \rangle := \mathbf{Q}[i] + \mathbf{d}[i] \cdot \varDelta\) // \(\mathbf{Q}[i] = \mathbf{V}[i] + \mathbf{u}[i]\varDelta\) and \(\mathbf{d}[i] = \mathbf{w}[i] + \mathbf{u}[i]\) \
4: // Combine the first \(d_{\mathsf{zk}} - 1\) CRT-generated field VOLE mask correlations \
5: \(q^* := \sum_{j=0}^{d_{\mathsf{zk}}-2} \bar{\mathbf{q}}_j \cdot \varDelta^j\) // \(\bar{\mathbf{q}}_j = \bar{\mathbf{v}}_j + \bar{\mathbf{u}}_j \varDelta\) \
6: // Allocate space for the constraint commitments \
7: **new** \(\langle \boldsymbol{z} \rangle_\lambda^{d_{\mathsf{zk}}}\), \(\boldsymbol{z} \in \mathbb{F}_{2^\lambda}^{C}\) // \(C = \ell + C_{\mathsf{owf}}\), see Table 3.3 \
8: // Verifier-side constraints that each of the \(\ell\) committed values is a bit \
9: \(\langle \boldsymbol{z}[0..\ell) \rangle_\lambda^{d_{\mathsf{zk}}} := \big(\mathsf{DegLift}(\langle \mathbf{w}[i] \rangle \cdot (\mathsf{ConstantToVOLE}(1) - \langle \mathbf{w}[i] \rangle); d_{\mathsf{zk}} - 2)\big)_{i \in [0..\ell)}\) \
10: // Compute the verifier-side evaluation of the degree-\(d_{\mathsf{zk}}\) OWF constraints \
11: \(\langle \boldsymbol{z}[\ell..C) \rangle_\lambda^{d_{\mathsf{zk}}} := \mathsf{OWFConstraints}(\langle \mathbf{w} \rangle, \mathsf{pk})\) \
12: Parse \(\langle \boldsymbol{z} \rangle_\lambda^{d_{\mathsf{zk}}}\) as \(\boldsymbol{b} \in \mathbb{F}_{2^\lambda}^{C}\) \
13: // Hash the constraint evaluation together with the mask-polynomial evaluation \
14: \(\tilde{q} := \mathsf{ZKHash}(\mathsf{chall}_2, (\boldsymbol{b} \Vert q^*))\) \
15: // Reconstruct the value \(\tilde{a}_0\) \
16: **return** \(\tilde{q} - \sum_{j=1}^{d_{\mathsf{zk}}-1} \tilde{a}_j \cdot \varDelta^j\)

**Fig. 7.19:** Signer and verifier algorithms for the ZK proof of the one-way function.

<!-- PDF page 64 -->

\(\mathsf{FAEST}.\mathsf{KeyGen}(\mathtt{param}, \mathtt{param}_{\mathsf{OWF}})\)

1: **do** \
2: &emsp;\(\mathbf{k} \leftarrow \{0,1\}^{\lambda}\) \
3: **while** \(\mathbf{k}[0] \wedge \mathbf{k}[1] \neq 0\) \
4: \(\mathbf{x} \leftarrow \{0,1\}^{N_{\mathsf{st\text{-}bits}}}\) \
5: \(\mathbf{y} := E_{\mathbf{k}}(\mathbf{x})\) \
6: \(\mathsf{sk} := \mathbf{k}\) \
7: \(\mathsf{pk} := (\mathbf{x}, \mathbf{y})\) \
8: **return** \((\mathsf{sk}, \mathsf{pk})\)

**Fig. 8.1:** FAEST key generation algorithm

## 8 The FAEST Signature Scheme

In this section we present the principal algorithms of the FAEST signature scheme:

- Section 8.1: Key Generation algorithm FAEST.KeyGen in Figure 8.1
- Section 8.2: Signing algorithm FAEST.Sign in Figure 8.2
- Section 8.3: Verification algorithm FAEST.Verify in Figure 8.3.

### 8.1 Key Generation

The key generation algorithm takes as input one of the parameter sets described in Table 3.2 via \(\mathtt{param}, \mathtt{param}_{\mathsf{OWF}}\). The selected parameter set fixes the security parameter \(\lambda\), the OWF input length \(N_{\mathsf{st\text{-}bits}}\), the OWF output length \(\beta N_{\mathsf{st\text{-}bits}}\), and the one-way function \(E\) (which is also specified in Table 3.2). Thus, \(\mathbf{x} \in \{0,1\}^{N_{\mathsf{st\text{-}bits}}}\) and \(E_{\mathbf{k}}(\mathbf{x}) \in \{0,1\}^{\beta N_{\mathsf{st\text{-}bits}}}\). The algorithm, given in Figure 8.1, is the same for all parameter sets.

The algorithm samples a candidate \(\mathbf{k} \in \{0,1\}^{\lambda}\) until the two least significant bits of \(\mathbf{k}\) (denoted \(\mathbf{k}[0]\) and \(\mathbf{k}[1]\)) are not both 1. This is a technical artifact used in the security proof, in particular this implies there exist some public keys \(\mathsf{pk}\) for which no valid \(\mathbf{k}\) can produce them. Once a valid \(\mathbf{k}\) is found, the algorithm generates a uniformly random \(\mathbf{x} \in \{0,1\}^{N_{\mathsf{st\text{-}bits}}}\), then evaluates the selected one-way function to obtain \(\mathbf{y} = E_{\mathbf{k}}(\mathbf{x}) \in \{0,1\}^{\beta N_{\mathsf{st\text{-}bits}}}\). The secret key is \(\mathsf{sk} = \mathbf{k}\), and the public key is \(\mathsf{pk} = (\mathbf{x}, \mathbf{y})\).

*Representation of keys.* Although Figure 8.1 defines the secret key abstractly as \(\mathsf{sk} = \mathbf{k}\), in an implementation, keys are stored as byte strings where the secret key additionally contains the public one-way function input \(\mathbf{x}\). Concretely, we encode:

\[
\mathsf{sk} = (\mathbf{x} \Vert \mathbf{k}), \qquad \mathsf{pk} = (\mathbf{x} \Vert \mathbf{y}),
\]

where \(\mathbf{x}\) is the public OWF input and \(\mathbf{k}\) the OWF key. The secret key is thus \(N_{\mathsf{st\text{-}bits}}/8 + \lambda/8\) bytes long and the public key \(N_{\mathsf{st\text{-}bits}}/8 + \beta N_{\mathsf{st\text{-}bits}}/8\) bytes (recall that \(N_{\mathsf{st\text{-}bits}} = \lambda\) for FAEST-EM and 128 for all FAEST variants). Including \(\mathbf{x}\) in the secret key allows a signer to recompute \(\mathsf{pk}\) by evaluating the one-way function.

### 8.2 Signing

The algorithm uses some procedures defined in previous sections. In particular, hash functions \(\mathsf{H}_i\), as described in Section 3.3. The challenges \(\mathsf{chall}_j\), \(j \in \{1, 2, 3\}\), are obtained using random oracle \(\mathsf{H}_2^j\). The signing algorithm runs in 4 phases, defined by the generation of the challenges.

<!-- PDF page 65 -->

\(\mathsf{FAEST}.\mathsf{Sign}(\mathsf{msg}, \mathsf{sk}, \mathsf{pk}; \mathtt{param}, \mathtt{param}_{\mathsf{OWF}}, \mathtt{param}_{\mathsf{VOLE}})\)

\(\rho \leftarrow \{0,1\}^{\lambda}\) &emsp; // For deterministic signing, set \(\rho := 0^{\lambda}\) \
1 : \(\mu := \mathsf{H}_2^0(\mathsf{pk} \Vert \mathsf{msg}; 2\lambda)\) \
2 : \((r, \mathsf{iv}^{\mathsf{pre}}) := \mathsf{H}_3(\mathsf{sk} \Vert \mu \Vert \rho)\) &emsp; // \(r \in \{0,1\}^{\lambda}\) and \(\mathsf{iv}^{\mathsf{pre}} \in \{0,1\}^{128}\) \
3 : \(\mathsf{iv} := \mathsf{H}_4(\mathsf{iv}^{\mathsf{pre}} \Vert \mu)\) \
4 : // Commit to the VOLEs and generate the CRT field masks \
5 : \((\mathsf{com}, \mathsf{decom}, \mathbf{c}_1, \ldots, \mathbf{c}_{\tau-1}, \mathbf{c}_{\mathsf{mult}}, \mathbf{u}, \mathbf{V}, (\bar{\mathbf{u}}_m, \bar{\mathbf{v}}_m)_{m \in [0..n_{\mathsf{mask}})}) := \mathsf{FAEST}.\mathsf{VOLECommit}(r, \mathsf{iv}, \hat{\ell}; \mathtt{param}, \mathtt{param}_{\mathsf{VOLE}})\) \
6 : \(\mathsf{chall}_1 := \mathsf{H}_2^1(\mu \Vert \mathsf{com} \Vert \mathbf{c}_1 \Vert \cdots \Vert \mathbf{c}_{\tau-1} \Vert \mathbf{c}_{\mathsf{mult}} \Vert \mathsf{iv}^{\mathsf{pre}}; 8\lambda + 64)\) &emsp; // \(\mathbf{c}_{\mathsf{mult}} \in \{0,1\}^{n_{\mathsf{mask}} \times \bar{n}_{\mathsf{mult}}}\) read row-major \
7 : // Prepare the two inputs to the four-output VOLE consistency hash \
8 : \(\mathbf{u}_0^{\mathsf{h}} := (\mathbf{u}[0], \ldots, \mathbf{u}[\ell-1], \bar{\mathbf{u}}_0, \ldots, \bar{\mathbf{u}}_{d_{\mathsf{zk}}-2}) \in \mathbb{F}_{2^{\lambda}}^{\ell + d_{\mathsf{zk}} - 1}\) \
9 : \(\mathbf{u}_1^{\mathsf{h}} := (\bar{\mathbf{u}}_{d_{\mathsf{zk}}-1}, \bar{\mathbf{u}}_{d_{\mathsf{zk}}}, \bar{\mathbf{u}}_{d_{\mathsf{zk}}+1}, \bar{\mathbf{u}}_{d_{\mathsf{zk}}+2}) \in \mathbb{F}_{2^{\lambda}}^4\) \
10 : \(\mathbf{V}_0^{\mathsf{h}} := (\mathbf{V}[0], \ldots, \mathbf{V}[\ell-1], \bar{\mathbf{v}}_0, \ldots, \bar{\mathbf{v}}_{d_{\mathsf{zk}}-2}) \in \mathbb{F}_{2^{\lambda}}^{\ell + d_{\mathsf{zk}} - 1}\) \
11 : \(\mathbf{V}_1^{\mathsf{h}} := (\bar{\mathbf{v}}_{d_{\mathsf{zk}}-1}, \bar{\mathbf{v}}_{d_{\mathsf{zk}}}, \bar{\mathbf{v}}_{d_{\mathsf{zk}}+1}, \bar{\mathbf{v}}_{d_{\mathsf{zk}}+2}) \in \mathbb{F}_{2^{\lambda}}^4\) \
12 : \(\widetilde{\mathbf{u}} := \mathsf{VOLEHash}(\mathsf{chall}_1, (\mathbf{u}_0^{\mathsf{h}}, \mathbf{u}_1^{\mathsf{h}})) \in \mathbb{F}_{2^{\lambda}}^4\) \
13 : \(\widetilde{\mathbf{V}} := \mathsf{VOLEHash}(\mathsf{chall}_1, (\mathbf{V}_0^{\mathsf{h}}, \mathbf{V}_1^{\mathsf{h}})) \in \mathbb{F}_{2^{\lambda}}^4\) \
14 : // Commit to the extended witness and derive the QuickSilver challenge \
15 : \(\mathbf{w} := \mathsf{FAEST}.\mathsf{ExtendWitness}(\mathsf{sk}, \mathsf{pk}; \mathtt{param}, \mathtt{param}_{\mathsf{OWF}}) \in \{0,1\}^{\ell}\) \
16 : \(\mathbf{d} := \mathbf{w} \oplus \mathbf{u}\) \
17 : \(\mathsf{chall}_2 := \mathsf{H}_2^2\big(\mathsf{chall}_1 \Vert \mathsf{ToBits}(\widetilde{\mathbf{u}}; \lambda, 4) \Vert \mathsf{ToBits}(\widetilde{\mathbf{V}}; \lambda, 4) \Vert \mathbf{d}; 3\lambda + 64\big)\) \
18 : // Compute the degree-\(d_{\mathsf{zk}}\) QuickSilver proof using the first \(d_{\mathsf{zk}} - 1\) CRT masks \
19 : \((\tilde{a}_0, \ldots, \tilde{a}_{d_{\mathsf{zk}}-1}) := \mathsf{ZK}.\mathsf{OWFProve}(\mathbf{w}, \mathbf{V}, (\bar{\mathbf{u}}_j, \bar{\mathbf{v}}_j)_{j \in [0..d_{\mathsf{zk}}-1)}, \mathsf{pk}, \mathsf{chall}_2; \mathtt{param}, \mathtt{param}_{\mathsf{OWF}})\) \
20 : \(\mathsf{ctr} \leftarrow -1, \quad \mathsf{decom}_I \leftarrow \bot\) \
21 : **while** \(\mathsf{decom}_I = \bot\) **do** \
22 : &emsp;**if** \(\mathsf{ctr} = 2^{32} - 1\) **then** \
23 : &emsp;&emsp;**return** \(\bot\) \
24 : &emsp;\(\mathsf{ctr} \leftarrow \mathsf{ctr} + 1\) \
25 : &emsp;\(\mathsf{chall}_3 \leftarrow \mathsf{H}_2^3\big(\mathsf{chall}_2 \Vert \mathsf{ToBits}((\tilde{a}_j)_{j \in [0..d_{\mathsf{zk}})}; \lambda, d_{\mathsf{zk}}) \Vert \mathsf{BitDec}(\mathsf{ctr}, 32); \lambda\big)\) \
26 : &emsp;**if** \(\mathsf{chall}_3[\lambda - w_{\mathsf{grind}}..\lambda) \ne 0^{w_{\mathsf{grind}}}\) **then** \
27 : &emsp;&emsp;**continue** \
28 : &emsp;\(I \leftarrow \mathsf{DecodeAllChall}_{\mathsf{3}}(\mathsf{chall}_3; \mathtt{param})\) \
29 : &emsp;\(\mathsf{decom}_I \leftarrow \mathsf{BAVC}.\mathsf{Open}(\mathsf{decom}, I; \mathtt{param}, \mathtt{param}_{\mathsf{VOLE}})\) \
30 : **return** \(\sigma := ((\mathbf{c}_i)_{i \in [1..\tau)}, \mathbf{c}_{\mathsf{mult}}, \widetilde{\mathbf{u}}, \mathbf{d}, \tilde{a}_1, \ldots, \tilde{a}_{d_{\mathsf{zk}}-1}, \mathsf{decom}_I, \mathsf{chall}_3, \mathsf{iv}^{\mathsf{pre}}, \mathsf{ctr})\)

**Fig. 8.2:** FAEST signing algorithm.

In phase 1, the signing procedure (Figure 8.2) starts by sampling \(\rho \in \{0,1\}^{\lambda}\) as signature randomness; in fully deterministic signing scenarios, \(\rho\) may simply be set to \(0^{\lambda}\). Next, it uses \(\mathsf{H}_2^0\) to hash together the public key \(\mathsf{pk}\) and the message \(\mathsf{msg}\), producing \(\mu \in \{0,1\}^{2\lambda}\). The signer then combines its secret key \(\mathsf{sk}\), the digest \(\mu\), and the randomness \(\rho\) as input to \(\mathsf{H}_3\). This call yields a \(\lambda\)-bit PRG seed \(r\) and a temporary 128-bit string \(\mathsf{iv}^{\mathsf{pre}}\). Another hash, \(\mathsf{H}_4(\mathsf{iv}^{\mathsf{pre}} \Vert \mu)\), produces the 128-bit IV \(\mathsf{iv}\); including the digest \(\mu\) binds the IV to the signed message. Using \((r, \mathsf{iv})\), the signer calls \(\mathsf{FAEST}.\mathsf{VOLECommit}(r, \mathsf{iv}, \hat{\ell}; \mathtt{param}, \mathtt{param}_{\mathsf{VOLE}})\), which returns the commitment \(\mathsf{com}\), the bulk decommitment \(\mathsf{decom}\), the correction vectors \(\mathbf{c}_1, \ldots, \mathbf{c}_{\tau-1}\), the gate-correction matrix \(\mathbf{c}_{\mathsf{mult}}\), the witness correlation \((\mathbf{u}, \mathbf{V})\), and the field-mask correlations \((\bar{\mathbf{u}}_m, \bar{\mathbf{v}}_m)_{m \in [0..n_{\mathsf{mask}})}\). Finally, the signer derives \(\mathsf{chall}_1\) from \(\mu, \mathsf{com}, \mathbf{c}_1, \ldots, \mathbf{c}_{\tau-1}, \mathbf{c}_{\mathsf{mult}}, \mathsf{iv}^{\mathsf{pre}}\) by calling \(\mathsf{H}_2^1\) and requesting \(8\lambda + 64\) output bits.

In phase 2, the signer prepares \(\widetilde{\mathbf{V}}\) and \(\widetilde{\mathbf{u}}\) for the VOLE consistency check. It sets \(\mathbf{u}_0^{\mathsf{h}} := (\mathbf{u}[0], \ldots, \mathbf{u}[\ell-1], \bar{\mathbf{u}}_0, \ldots, \bar{\mathbf{u}}_{d_{\mathsf{zk}}-2})\) and \(\mathbf{u}_1^{\mathsf{h}} := (\bar{\mathbf{u}}_{d_{\mathsf{zk}}-1}, \bar{\mathbf{u}}_{d_{\mathsf{zk}}}, \bar{\mathbf{u}}_{d_{\mathsf{zk}}+1}, \bar{\mathbf{u}}_{d_{\mathsf{zk}}+2})\), embedding

<!-- PDF page 66 -->

each bit \(\mathbf{u}[i]\) canonically in \(\mathbb{F}_{2^{\lambda}}\). Similarly, it sets \(\mathbf{V}_0^{\mathsf{h}} := (\mathbf{V}[0], \ldots, \mathbf{V}[\ell-1], \bar{\mathbf{v}}_0, \ldots, \bar{\mathbf{v}}_{d_{\mathsf{zk}}-2})\) and \(\mathbf{V}_1^{\mathsf{h}} := (\bar{\mathbf{v}}_{d_{\mathsf{zk}}-1}, \bar{\mathbf{v}}_{d_{\mathsf{zk}}}, \bar{\mathbf{v}}_{d_{\mathsf{zk}}+1}, \bar{\mathbf{v}}_{d_{\mathsf{zk}}+2})\). It evaluates VOLEHash on both inputs, obtaining \(\widetilde{\mathbf{u}}, \widetilde{\mathbf{V}} \in \mathbb{F}_{2^{\lambda}}^4\) directly. Next, it generates the extended witness by calling \(\mathsf{FAEST}.\mathsf{ExtendWitness}\), producing \(\mathbf{w} \in \{0,1\}^{\ell}\), and computes \(\mathbf{d} := \mathbf{w} \oplus \mathbf{u}\) and derives \(\mathsf{chall}_2\) by hashing together \(\mathsf{chall}_1\), \(\widetilde{\mathbf{u}}\), \(\widetilde{\mathbf{V}}\), and \(\mathbf{d}\).

In phase 3, the signer generates the QuickSilver proof. It uses \(\mathbf{V}\) to construct the degree-1 commitments to the bits of \(\mathbf{w}\), and uses \((\bar{\mathbf{u}}_j, \bar{\mathbf{v}}_j)_{j \in [0..d_{\mathsf{zk}}-1)}\) as the field-mask correlations for the QuickSilver check. It calls

\[
(\tilde{a}_0, \ldots, \tilde{a}_{d_{\mathsf{zk}}-1}) \leftarrow \mathsf{ZK}.\mathsf{OWFProve}(\mathbf{w}, \mathbf{V}, (\bar{\mathbf{u}}_j, \bar{\mathbf{v}}_j)_{j \in [0..d_{\mathsf{zk}}-1)}, \mathsf{pk}, \mathsf{chall}_2; \mathtt{param}, \mathtt{param}_{\mathsf{OWF}}),
\]

which generates the \(d_{\mathsf{zk}}\) QuickSilver proof values \(\tilde{a}_0, \ldots, \tilde{a}_{d_{\mathsf{zk}}-1}\). Using these proof components and after initializing a counter \(\mathsf{ctr}\) for the grinding step, the signer creates the final Fiat–Shamir challenge \(\mathsf{chall}_3\). It repeatedly calls Using these proof components, the signer repeatedly computes

\[
\mathsf{chall}_3 := \mathsf{H}_2^3\big(\mathsf{chall}_2 \Vert \mathsf{ToBits}((\tilde{a}_j)_{j \in [0..d_{\mathsf{zk}})}; \lambda, d_{\mathsf{zk}}) \Vert \mathsf{BitDec}(\mathsf{ctr}, 32); \lambda\big).
\]

It checks whether \(\mathsf{chall}_3[\lambda - w_{\mathsf{grind}}..\lambda) = 0^{w_{\mathsf{grind}}}\). Once it has found such a challenge, it calls \(I \leftarrow \mathsf{DecodeAllChall}_{\mathsf{3}}(\mathsf{chall}_3; \mathtt{param})\). The challenge decoder checks the grinding suffix and decodes the first \(\lambda - w_{\mathsf{grind}}\) bits into \(I = (\mathit{\Delta}_0, \ldots, \mathit{\Delta}_{\tau-1})\). The signer then calls \(\mathsf{decom}_I \leftarrow \mathsf{BAVC}.\mathsf{Open}(\mathsf{decom}, I; \mathtt{param}, \mathtt{param}_{\mathsf{VOLE}})\). If the opening procedure returns \(\bot\), the signer increments \(\mathsf{ctr}\) and repeats the grinding step.

Finally, in phase 4, it generates the signature \(\sigma\) which consists of:

- The \(\tau - 1\) correction vectors \(\{\mathbf{c}_i\}_{i=1}^{\tau-1}\);
- The gate corrections \(\mathbf{c}_{\mathsf{mult}}\) for the VOLE generation;
- The hashed VOLE secret \(\widetilde{\mathbf{u}}\);
- The commitment to the extended witness \(\mathbf{d}\);
- The QuickSilver proof parts \(\tilde{a}_1, \ldots, \tilde{a}_{d_{\mathsf{zk}}-1}\);
- The partial decommitment \(\mathsf{decom}_I\);
- The last challenge \(\mathsf{chall}_3\);
- The 128-bit string \(\mathsf{iv}^{\mathsf{pre}}\);
- The final counter \(\mathsf{ctr}\).

The signature is composed by the elements given in the ordered list above. Each \(\mathbf{c}_i\) and \(\mathbf{d}\) consists of an \(\ell\)-bit vector; every element of \(\mathbb{F}_{2^{\lambda}}\) is described using \(\mathsf{ToBits}(\cdot; \lambda)\); \(\mathsf{decom}_I\) has length \(n_{\mathsf{leafcom}} \lambda \tau + T_{\mathsf{open}} \lambda\); \(\mathsf{chall}_3\) has length \(\lambda\); \(\mathsf{iv}^{\mathsf{pre}}\) has length 128; and \(\mathsf{ctr}\) is given as \(\mathsf{BitDec}(\mathsf{ctr}, 32)\).

The gate corrections \(\mathbf{c}_{\mathsf{mult}} \in \{0,1\}^{n_{\mathsf{mask}} \times \bar{n}_{\mathsf{mult}}}\) are represented in row-major order in both the signature and the input to \(\mathsf{H}_2^1\). Since \(\bar{n}_{\mathsf{mult}} = 8\lceil n_{\mathsf{mult}}/8 \rceil\), each row occupies exactly \(\lceil n_{\mathsf{mult}}/8 \rceil\) bytes, with \(\bar{n}_{\mathsf{mult}} - n_{\mathsf{mult}}\) bits of zero padding.

### 8.3 Verification

The verification algorithm \(\mathsf{FAEST}.\mathsf{Verify}\) is shown in Figure 8.3. The verifier begins by parsing the signature \(\sigma\) into its components: the correction vectors \(\{\mathbf{c}_i\}\), the gate corrections \(\mathbf{c}_{\mathsf{mult}}\), the hashed VOLE secret \(\widetilde{\mathbf{u}}\), the witness commitment \(\mathbf{d}\), the QuickSilver proof pieces \(\tilde{a}_1, \ldots, \tilde{a}_{d_{\mathsf{zk}}-1}\), the partial opening \(\mathsf{decom}_I\), the final challenge \(\mathsf{chall}_3\), the bit-string \(\mathsf{iv}^{\mathsf{pre}}\), and the grind counter \(\mathsf{ctr}\). It then re-computes \(\mu := \mathsf{H}_2^0(\mathsf{pk} \Vert \mathsf{msg}; 2\lambda)\) and obtains \(\mathsf{iv} = \mathsf{H}_4(\mathsf{iv}^{\mathsf{pre}} \Vert \mu)\). If \(\mathsf{chall}_3\)’s last \(w_{\mathsf{grind}}\) bits are not zero, the verifier aborts immediately, as it implies the signer did not correctly perform the grinding step.

Otherwise, the verifier calls

\[
(\mathsf{com}, \mathbf{Q}, (\bar{\mathbf{q}}_m)_{m \in [0..n_{\mathsf{mask}})}, \mathit{\Delta}) \leftarrow \mathsf{FAEST}.\mathsf{VOLEReconstruct}(\mathsf{chall}_3, \mathsf{decom}_I, \mathbf{c}_1, \ldots, \mathbf{c}_{\tau-1}, \mathbf{c}_{\mathsf{mult}}, \mathsf{iv}, \hat{\ell}; \mathtt{param}, \mathtt{param}_{\mathsf{VOLE}}),
\]

<!-- PDF page 67 -->

\(\mathsf{FAEST}.\mathsf{Verify}(\mathsf{msg}, \mathsf{pk}, \sigma; \mathtt{param}, \mathtt{param}_{\mathsf{OWF}}, \mathtt{param}_{\mathsf{VOLE}})\)

Input: \(\mathsf{msg} \in \{0,1\}^*\), \(\mathsf{pk} \in \{0,1\}^{N_{\mathsf{st}\text{-}\mathsf{bits}}} \times \{0,1\}^{\beta N_{\mathsf{st}\text{-}\mathsf{bits}}}\), and \(\sigma \in \{0,1\}^*\) \
Output: \(b \in \{\mathtt{false}, \mathtt{true}\}\) \
1 : Parse \(\sigma = ((\mathbf{c}_i)_{i \in [1..\tau)}, \mathbf{c}_{\mathsf{mult}}, \widetilde{\mathbf{u}}, \mathbf{d}, \tilde{a}_1, \ldots, \tilde{a}_{d_{\mathsf{zk}}-1}, \mathsf{decom}_I, \mathsf{chall}_3, \mathsf{iv}^{\mathsf{pre}}, \mathsf{ctr})\) \
2 : **if** parsing fails **then** \
3 : &emsp;**return** false \
4 : \(\mu \leftarrow \mathsf{H}_2^0(\mathsf{pk} \Vert \mathsf{msg}; 2\lambda)\) \
5 : \(\mathsf{iv} \leftarrow \mathsf{H}_4(\mathsf{iv}^{\mathsf{pre}} \Vert \mu)\) \
6 : **if** \(\mathsf{chall}_3[\lambda - w_{\mathsf{grind}}..\lambda) \ne 0^{w_{\mathsf{grind}}}\) **then** \
7 : &emsp;**return** false \
8 : // Reconstruct the witness VOLE, the CRT field masks, and the field challenge \
9 : \(\mathsf{rec} \leftarrow \mathsf{FAEST}.\mathsf{VOLEReconstruct}(\mathsf{chall}_3, \mathsf{decom}_I, \mathbf{c}_1, \ldots, \mathbf{c}_{\tau-1}, \mathbf{c}_{\mathsf{mult}}, \mathsf{iv}, \hat{\ell}; \mathtt{param}, \mathtt{param}_{\mathsf{VOLE}})\) \
10 : **if** \(\mathsf{rec} = \bot\) **then** \
11 : &emsp;**return** false \
12 : \((\mathsf{com}, \mathbf{Q}, (\bar{\mathbf{q}}_m)_{m \in [0..n_{\mathsf{mask}})}, \mathit{\Delta}) \leftarrow \mathsf{rec}\) \
13 : \(\mathsf{chall}_1 \leftarrow \mathsf{H}_2^1(\mu \Vert \mathsf{com} \Vert \mathbf{c}_1 \Vert \cdots \Vert \mathbf{c}_{\tau-1} \Vert \mathbf{c}_{\mathsf{mult}} \Vert \mathsf{iv}^{\mathsf{pre}}; 8\lambda + 64)\) \
14 : \(\mathbf{Q}_0^{\mathsf{h}} := (\mathbf{Q}[0], \ldots, \mathbf{Q}[\ell-1], \bar{\mathbf{q}}_0, \ldots, \bar{\mathbf{q}}_{d_{\mathsf{zk}}-2}) \in \mathbb{F}_{2^{\lambda}}^{\ell + d_{\mathsf{zk}} - 1}\) \
15 : \(\mathbf{Q}_1^{\mathsf{h}} := (\bar{\mathbf{q}}_{d_{\mathsf{zk}}-1}, \bar{\mathbf{q}}_{d_{\mathsf{zk}}}, \bar{\mathbf{q}}_{d_{\mathsf{zk}}+1}, \bar{\mathbf{q}}_{d_{\mathsf{zk}}+2}) \in \mathbb{F}_{2^{\lambda}}^4\) \
16 : \(\widetilde{\mathbf{Q}} := \mathsf{VOLEHash}(\mathsf{chall}_1, (\mathbf{Q}_0^{\mathsf{h}}, \mathbf{Q}_1^{\mathsf{h}})) \in \mathbb{F}_{2^{\lambda}}^4\) \
17 : \(\mathbf{D} := \widetilde{\mathbf{Q}} + \mathit{\Delta} \cdot \widetilde{\mathbf{u}} \in \mathbb{F}_{2^{\lambda}}^4\) \
18 : \(\mathsf{chall}_2 \leftarrow \mathsf{H}_2^2\big(\mathsf{chall}_1 \Vert \mathsf{ToBits}(\widetilde{\mathbf{u}}; \lambda, 4) \Vert \mathsf{ToBits}(\mathbf{D}; \lambda, 4) \Vert \mathbf{d}; 3\lambda + 64\big)\) \
19 : // Verify the degree-\(d_{\mathsf{zk}}\) QuickSilver proof using the first \(d_{\mathsf{zk}} - 1\) field-mask correlations \
20 : \(\tilde{a}_0 \leftarrow \mathsf{ZK}.\mathsf{OWFVerify}(\mathbf{d}, \mathbf{Q}, (\bar{\mathbf{q}}_j)_{j \in [0..d_{\mathsf{zk}}-1)}, \mathsf{pk}, \mathsf{chall}_2, \mathit{\Delta}, \tilde{a}_1, \ldots, \tilde{a}_{d_{\mathsf{zk}}-1}; \mathtt{param}, \mathtt{param}_{\mathsf{OWF}})\) \
21 : \(\mathsf{chall}'_3 \leftarrow \mathsf{H}_2^3\big(\mathsf{chall}_2 \Vert \mathsf{ToBits}((\tilde{a}_j)_{j \in [0..d_{\mathsf{zk}})}; \lambda, d_{\mathsf{zk}}) \Vert \mathsf{BitDec}(\mathsf{ctr}, 32); \lambda\big)\) \
22 : **return** true if \(\mathsf{chall}_3 = \mathsf{chall}'_3\), and false otherwise

**Fig. 8.3:** FAEST verification algorithm.

which reconstructs all leaves except those indicated by the index vector embedded in \(\mathsf{chall}_3\). This procedure will internally re-expand the GGM tree from the partial seeds, add each VOLE correction vector \(\mathbf{c}_i\), and finally produce the VOLE commitment \(\mathsf{com}\) along with a re-constructed matrix \(\mathbf{Q}\) of VOLE tags for the proofs and \((\bar{\mathbf{q}}_m)_{m \in [0..n_{\mathsf{mask}})}\) for the checks. The function also returns \(\mathit{\Delta}\) as used by the QuickSilver proof. If VOLEReconstruct fails or returns \(\bot\), the verifier rejects. Otherwise, it re-computes the first challenge \(\mathsf{chall}_1 := \mathsf{H}_2^1(\mu \Vert \mathsf{com} \Vert \mathbf{c}_1 \Vert \ldots \Vert \mathbf{c}_{\tau-1} \Vert \mathbf{c}_{\mathsf{mult}} \Vert \mathsf{iv}^{\mathsf{pre}}; 8\lambda + 64)\).

Next, the verifier splits up the \(\mathbf{Q}\) VOLE tags in those that are hashed using VOLEHash (\((\mathbf{Q}_0^{\mathsf{h}})\) and those that serve as blinding \((\mathbf{Q}_1^{\mathsf{h}})\) and evaluates the hash with input \(\mathsf{chall}_1\), computing \(\widetilde{\mathbf{Q}}\). It then calculates the value \(\mathbf{D} := \widetilde{\mathbf{Q}} + \mathit{\Delta} \cdot \widetilde{\mathbf{u}}\) that should correspond to a correct evaluation of the VOLE hash on the prover’s secret \(\mathbf{V}\) and its blinding values. This permits to reconstruct

\[
\mathsf{chall}_2 := \mathsf{H}_2^2\big(\mathsf{chall}_1 \Vert \mathsf{ToBits}(\widetilde{\mathbf{u}}; \lambda, 4) \Vert \mathsf{ToBits}(\mathbf{D}; \lambda, 4) \Vert \mathbf{d}; 3\lambda + 64\big).
\]

In the final step, the verifier checks the QuickSilver proof. It derives

\[
\tilde{a}_0 \leftarrow \mathsf{ZK}.\mathsf{OWFVerify}\big(\mathbf{d}, \mathbf{Q}, (\bar{\mathbf{q}}_j)_{j \in [0..d_{\mathsf{zk}}-1)}, \mathsf{pk}, \mathsf{chall}_2, \mathit{\Delta}, \tilde{a}_1, \ldots, \tilde{a}_{d_{\mathsf{zk}}-1}; \mathtt{param}, \mathtt{param}_{\mathsf{OWF}}\big),
\]

recovering the missing piece \(\tilde{a}_0\). With all \(d_{\mathsf{zk}}\) proof values, the verifier is able to compute \(\mathsf{chall}'_3 \leftarrow \mathsf{H}_2^3\big(\mathsf{chall}_2 \Vert \mathsf{ToBits}((\tilde{a}_j)_{j \in [0..d_{\mathsf{zk}})}; \lambda, d_{\mathsf{zk}}) \Vert \mathsf{BitDec}(\mathsf{ctr}, 32); \lambda\big)\). If \(\mathsf{chall}'_3\) does not match the provided \(\mathsf{chall}_3\), the verifier rejects; otherwise, it accepts.

<!-- PDF page 68 -->

## 9 Performance Analysis

We provide two implementations of FAEST as part of the proposal. The first is a reference implementation in standard C, while the second is an architecture-specific C++ implementation with optimizations aimed at modern 64-bit CPUs It supports x86-64 with the AVX2 and AES-NI instruction set extensions, as commonly seen in Intel and AMD CPUs, as well as AArch64 (ARM) which are common in mobile devices and Apple M-series CPUs. Note that the “optimized implementation” required by NIST is identical to the reference implementation. Both implementations were built using the eXtended Keccak Code Package (XKCP) and OpenSSL libraries.

We used a few techniques worth mentioning in the x86-64 implementation. To hash efficiently, especially for grinding, we used a feature of XKCP to run four Keccak permutations in parallel, with instruction level parallelism. For converting \(\mathbf{V}\) and \(\mathbf{Q}\) from column to row major order, we used an extension of Eklundh’s matrix transposition algorithm [TE76]. Our use of AES as a PRG is limited by only generating a few blocks of output for each key, and most implementations of the AES key schedule are relatively inefficient in this setting. To improve the performance of our PRGs, we adapted the approach of Gueron et al. [GLNP15] to run four AES key schedules in parallel with vectorization. Finally, for ConvertToVOLE we adapted an efficient algorithm for parity checking Hamming codes [LLH20].<sup>15</sup>

*Benchmarking Setup.* We measured the performance of both implementations using a single core of the benchmarking system while having the systems otherwise idle.

We consider two different benchmarking platforms:

- (1) A notebook with an Intel Core Ultra 9 285H processor of the Arrow Lake family running Linux 7.1.9. We compile with GCC 16.2.1 and pin the benchmark to a performance core with up to 5.4 GHz.
- (2) A 13-inch MacBook Pro (2020) with an Apple M1 processor running macOS 26.5, with performance cores of up to 3.2 GHz. We compile with Apple Clang 21.0.0 for the `armv8-a+crypto` target.
- (3) A Google Pixel 6a phone from 2022 running GrapheneOS (Android 17) after a reboot. We compile with Clang 21.0.0 Android NDK r29 and pin the benchmark to a Cortex-X1 core with up to 2.8 GHz).

Our benchmarks are implemented using the Catch2 framework<sup>16</sup>. Additionally, we count CPU cycles on the x86-64 platform using code from PQShield’s Signature Zoo<sup>17</sup>. Runtimes of the respective algorithms are given in milliseconds and CPU cycles. Times and cycles for the architecture-specific implementation were averaged over 1000 runs on platforms (1) and (2), while the times for the phone (3) and for the reference implementation were averaged over 100 runs.

*Performance.* Table 9.1 shows the performance of the architecture-specific implementation on the benchmarking platforms. For completeness, we also provide runtimes of our reference implementation in Table 9.2, *which is not optimized for performance*. Finally, Table 9.3 summarizes the changes compared to FAEST v2 of the signing and verification performance (measured on platform (1)), as well as signature size.

<sup>15</sup> The paper presents the algorithm as an encoding algorithm for Hadamard codes, the dual of Hamming codes. The transpose of this algorithm calculates the parity for a Hamming code.

<sup>16</sup> `https://github.com/catchorg/Catch2`

<sup>17</sup> `https://github.com/PQShield/nist-sigs-zoo/blob/1dddd7e76a7565d350a90cd9da333fecf8fc946f/bench-common/harness_common.h`

<!-- PDF page 69 -->

**Table 9.1:** Benchmark results for the architecture-specific implementation.

| Scheme | Runtimes / (in ns, cyc.) / KeyGen | Runtimes / (in ns, cyc.) / KeyGen | Runtimes / (in ms, Mcyc.) / Sign | Runtimes / (in ms, Mcyc.) / Sign | Runtimes / (in ms, Mcyc.) / Verify | Runtimes / (in ms, Mcyc.) / Verify |
| --- | --- | --- | --- | --- | --- | --- |
| Intel Arrow Lake Notebook (System (1)) | Intel Arrow Lake Notebook (System (1)) | Intel Arrow Lake Notebook (System (1)) | Intel Arrow Lake Notebook (System (1)) | Intel Arrow Lake Notebook (System (1)) | Intel Arrow Lake Notebook (System (1)) | Intel Arrow Lake Notebook (System (1)) |
| FAEST-128f | 77 | 389 | 0.352 | 1.7 | 0.239 | 1.2 |
| FAEST-128s | 77 | 388 | 2.172 | 10.6 | 1.679 | 8.1 |
| FAEST-192f | 138 | 696 | 1.817 | 9.1 | 1.422 | 7.3 |
| FAEST-192s | 137 | 695 | 10.824 | 53.9 | 8.428 | 42.6 |
| FAEST-256f | 165 | 839 | 1.981 | 9.7 | 1.603 | 7.9 |
| FAEST-256s | 165 | 837 | 12.860 | 62.6 | 12.417 | 60.6 |
| FAEST-EM-128f | 83 | 420 | 0.307 | 1.5 | 0.190 | 0.9 |
| FAEST-EM-128s | 83 | 421 | 1.532 | 7.5 | 1.176 | 5.7 |
| FAEST-EM-192f | 143 | 726 | 1.136 | 5.7 | 0.845 | 4.3 |
| FAEST-EM-192s | 143 | 723 | 6.374 | 31.9 | 5.793 | 29.1 |
| FAEST-EM-256f | 190 | 964 | 1.702 | 8.5 | 1.416 | 6.9 |
| FAEST-EM-256s | 190 | 965 | 10.761 | 51.4 | 9.980 | 49.4 |
| Apple M1 MacBook (System (2)) | Apple M1 MacBook (System (2)) | Apple M1 MacBook (System (2)) | Apple M1 MacBook (System (2)) | Apple M1 MacBook (System (2)) | Apple M1 MacBook (System (2)) | Apple M1 MacBook (System (2)) |
| FAEST-128f | 601 |  | 0.727 |  | 0.480 |  |
| FAEST-128s | 589 |  | 4.758 |  | 3.354 |  |
| FAEST-192f | 624 |  | 2.191 |  | 1.701 |  |
| FAEST-192s | 615 |  | 17.090 |  | 10.625 |  |
| FAEST-256f | 622 |  | 3.229 |  | 2.658 |  |
| FAEST-256s | 620 |  | 20.616 |  | 20.050 |  |
| FAEST-EM-128f | 582 |  | 0.685 |  | 0.386 |  |
| FAEST-EM-128s | 590 |  | 3.595 |  | 2.574 |  |
| FAEST-EM-192f | 594 |  | 1.520 |  | 1.174 |  |
| FAEST-EM-192s | 591 |  | 10.987 |  | 9.589 |  |
| FAEST-EM-256f | 593 |  | 2.701 |  | 2.147 |  |
| FAEST-EM-256s | 594 |  | 16.393 |  | 15.170 |  |
| Google Pixel 6a Phone (System (3)) | Google Pixel 6a Phone (System (3)) | Google Pixel 6a Phone (System (3)) | Google Pixel 6a Phone (System (3)) | Google Pixel 6a Phone (System (3)) | Google Pixel 6a Phone (System (3)) | Google Pixel 6a Phone (System (3)) |
| FAEST-128f | 4 699 |  | 1.177 |  | 0.810 |  |
| FAEST-128s | 4 760 |  | 8.690 |  | 6.630 |  |
| FAEST-192f | 4 745 |  | 4.343 |  | 3.325 |  |
| FAEST-192s | 4 801 |  | 32.540 |  | 22.559 |  |
| FAEST-256f | 4 929 |  | 6.792 |  | 5.531 |  |
| FAEST-256s | 4 805 |  | 46.909 |  | 46.469 |  |
| FAEST-EM-128f | 5 823 |  | 1.336 |  | 0.810 |  |
| FAEST-EM-128s | 5 984 |  | 7.533 |  | 5.675 |  |
| FAEST-EM-192f | 6 067 |  | 3.244 |  | 2.532 |  |
| FAEST-EM-192s | 5 758 |  | 23.694 |  | 22.409 |  |
| FAEST-EM-256f | 5 952 |  | 6.203 |  | 4.896 |  |
| FAEST-EM-256s | 6 181 |  | 40.598 |  | 38.304 |  |

<!-- PDF page 70 -->

**Table 9.2:** Benchmark results for the reference implementation measured on benchmarking system (1).

| Scheme | Runtimes / (in µs) / KeyGen | Runtimes / (in ms) / Sign | Runtimes / (in ms) / Verify |
| --- | --- | --- | --- |
| FAEST-128f | 0.080 | 20.335 | 11.148 |
| FAEST-128s | 0.079 | 38.930 | 29.011 |
| FAEST-192f | 0.092 | 92.968 | 49.427 |
| FAEST-192s | 0.092 | 152.313 | 103.969 |
| FAEST-256f | 0.114 | 132.376 | 72.850 |
| FAEST-256s | 0.113 | 246.704 | 187.455 |
| FAEST-EM-128f | 0.082 | 15.636 | 7.785 |
| FAEST-EM-128s | 0.083 | 18.533 | 10.235 |
| FAEST-EM-192f | 15.912 | 62.417 | 30.798 |
| FAEST-EM-192s | 15.866 | 71.113 | 38.321 |
| FAEST-EM-256f | 26.476 | 110.206 | 54.899 |
| FAEST-EM-256s | 26.413 | 121.449 | 65.475 |

**Table 9.3:** Changes in runtime and signature size compared to FAEST v2. The runtime are from the architecture-specific implementation for x86-64 with AVX2 measured on benchmarking system (1).

| Scheme | Sign (ms) / **v3** | Sign (ms) / v2 | Sign (ms) / Change | Verify (ms) / **v3** | Verify (ms) / v2 | Verify (ms) / Change | Signature (B) / **v3** | Signature (B) / v2 | Signature (B) / Change |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| FAEST-128f | 0.352 | 0.302 | 16.6 % | 0.239 | 0.244 | \(\mathbf{-1.9\,\%}\) | 5 170 | 5 924 | \(\mathbf{-12.7\,\%}\) |
| FAEST-128s | 2.172 | 2.192 | \(\mathbf{-0.9\,\%}\) | 1.679 | 1.726 | \(\mathbf{-2.7\,\%}\) | 4 066 | 4 506 | \(\mathbf{-9.8\,\%}\) |
| FAEST-192f | 1.817 | 1.757 | 3.4 % | 1.422 | 1.537 | \(\mathbf{-7.5\,\%}\) | 11 738 | 14 948 | \(\mathbf{-21.5\,\%}\) |
| FAEST-192s | 10.824 | 11.195 | \(\mathbf{-3.3\,\%}\) | 8.428 | 8.928 | \(\mathbf{-5.6\,\%}\) | 9 410 | 11 260 | \(\mathbf{-16.4\,\%}\) |
| FAEST-256f | 1.981 | 1.862 | 6.4 % | 1.603 | 1.791 | \(\mathbf{-10.4\,\%}\) | 20 856 | 26 548 | \(\mathbf{-21.4\,\%}\) |
| FAEST-256s | 12.860 | 13.479 | \(\mathbf{-4.6\,\%}\) | 12.417 | 13.428 | \(\mathbf{-7.5\,\%}\) | 16 626 | 20 696 | \(\mathbf{-19.7\,\%}\) |
| FAEST-EM-128f | 0.307 | 0.229 | 34.2 % | 0.190 | 0.187 | 1.7 % | 4 170 | 5 060 | \(\mathbf{-17.6\,\%}\) |
| FAEST-EM-128s | 1.532 | 1.596 | \(\mathbf{-4.1\,\%}\) | 1.176 | 1.286 | \(\mathbf{-8.6\,\%}\) | 3 466 | 3 906 | \(\mathbf{-11.3\,\%}\) |
| FAEST-EM-192f | 1.136 | 1.142 | \(\mathbf{-0.5\,\%}\) | 0.845 | 0.996 | \(\mathbf{-15.2\,\%}\) | 9 818 | 12 380 | \(\mathbf{-20.7\,\%}\) |
| FAEST-EM-192s | 6.374 | 6.887 | \(\mathbf{-7.5\,\%}\) | 5.793 | 6.436 | \(\mathbf{-10.0\,\%}\) | 7 874 | 9 340 | \(\mathbf{-15.7\,\%}\) |
| FAEST-EM-256f | 1.702 | 1.585 | 7.4 % | 1.416 | 1.573 | \(\mathbf{-10.0\,\%}\) | 18 084 | 23 476 | \(\mathbf{-23.0\,\%}\) |
| FAEST-EM-256s | 10.761 | 11.201 | \(\mathbf{-3.9\,\%}\) | 9.980 | 10.975 | \(\mathbf{-9.1\,\%}\) | 14 554 | 17 984 | \(\mathbf{-19.1\,\%}\) |

<!-- PDF page 71 -->

## 10 Security Evaluation

In this section, we evaluate the security of FAEST. We start by describing the best known concrete attacks against the scheme, and then present formal security analysis in both the random oracle and quantum random oracle models.

### 10.1 Security Against Known Attacks

We now analyze the security of FAEST with respect to known attacks.

The cryptographic primitives used in FAEST are the one-way functions (OWF) based on AES or EM-AES, as well as the AES-CTR PRG and the SHA3 hash functions SHAKE-128 and SHAKE-256 (Section 3.3). While we, in fact, exploit the PRG security of these primitives, we will call them one-way functions here to distinguish them from the other PRGs used, and for consistency with MPC-in-the-head based signature constructions. In Section 10.2, we give a detailed analysis of the security of the OWF constructions. The other primitives have all been previously standardized by NIST (SP 800-90A for the AES-CTR PRG, and FIPS 202 for SHA3), have received a large amount of scrutiny and are used ubiquitously in applications today. There are no known attacks on the pseudo-randomness of AES-CTR, nor on the pseudo-randomness or collision-resistance of SHA3, that perform much better than exhaustive search. In our security proof, we also model the SHA3 hash functions we use as random oracles. This is a standard practice in security analysis of cryptography, and it is widely believed that instantiating random oracles using SHA3 — with appropriate domain separation — does not lead to any security weaknesses in typical protocols that do not make any non-black-box use of the hash function.

**10.1.1 Brute Force the Public Key.** The simplest attack strategy is to attempt to invert the OWF output given in the public key, in order to recover the signing key. This is essentially a key recovery attack on AES, given one or two ciphertext blocks. A couple of slight differences must be accounted for, however. Firstly, in our case, since KeyGen uses rejection sampling to sample a key such that the first two bits are not both 1, the effective key space is reduced slightly in size. Secondly, since there are only one or two blocks of AES output in the public key, it is possible that there are collisions, and the attacker could find a different key \(k'\) that is still a preimage of the OWF. As discussed in Section 10.2.4, this has only a minimal impact on security, and we estimate the attack cost for the FAEST and FAEST-EM instances to be between \(2^{\lambda-2}\) and \(2^{\lambda-1}\) evaluations of AES-\(\lambda\). So, our OWFs lose only around 1–2 bits of security, compared with standard AES encryption.

**10.1.2 Brute Force the PRG.** Another way to try to recover the signing key is to attack the pseudo-random generator PRG, used in the \(\mathsf{BAVC}.\mathsf{Commit}\) and ConvertToVOLE procedures. As described in Section 3.3, PRG is built using AES-CTR at the \(\lambda\)-bit security level, with a random, per-signature IV and a tweak that varies at different places in the signature. Suppose an attacker is attempting to recover the secret key, given just one signature. If the same \((\mathsf{iv}, \mathsf{twk})\) pair is used in several PRG calls, an attacker may attempt to mount a multi-target attack, where a single key guess is tested for correctness with \(n\) possible candidates. If testing correctness with respect to all \(n\) candidates is cheaper than computing \(n\) AES-CTR outputs, then this can be cheaper than a naive brute-force attack. This is a type of time/space tradeoff attack, which has been explored in other post-quantum signature schemes like Picnic [DN19].

We argue that FAEST is not susceptible to such attacks, because of the way the tweaks are chosen. First, consider the length-doubling tweakable PRGs (tPRGs) used in the tree-based vector commitment algorithm, \(\mathsf{BAVC}.\mathsf{Commit}\). At each level of the tree, a signature

<!-- PDF page 72 -->

reveals all-but-one of the keys corresponding to the nodes at that level. Given a candidate guess \(g\) for a missing key, the guess can be verified by expanding \(g\) into two new keys using PRG, and then comparing these keys with the corresponding known left/right keys in the tree. If there is a match, it’s likely (unless we have found a collision in one half of the PRG output) that \(g\) is the correct missing key and allows recovering the missing leaf, which then leaks the secret witness. A second place<sup>18</sup> PRG is used is in the ConvertToVOLE algorithm, where each seed \(\mathsf{sd}_i\) is expanded, and then the sum of these outputs forms the vector \(\mathbf{u}\) used to mask the witness. Since all-but-one of the seeds are known, this tPRG may be attacked in a similar way, since given any guess \(g\) and the first block of AES-CTR under key \(g\), one gets a candidate signing key \(k\) that can be tested for. As different tweaks are used for each of the described invocations of PRG, a multi-target attack against them is not possible. We conclude that the cost of key recovery through these uses of the PRG is the same as that of attacking a single target of a PRG based on AES-CTR, which requires e.g. \(\approx 2^{\lambda}\) AES evaluations in the classical setting to obtain a success probability close to 1.

*Given Multiple Signatures.* Suppose the attacker is given up to \(Q_{\mathsf{sig}}\) signatures. Since each signature uses an independent, random \(\mathsf{iv} \in \{0,1\}^{128}\), we expect all IVs to be unique with good probability, as long as \(Q_{\mathsf{sig}} < 2^{64}\). If the IVs are unique then we are not aware of any attacks that exploit having multiple signatures and perform better than the single signature attack described above. If there are a small number of collisions, say \(c\), then the attack’s complexity will be reduced by a factor of \(c\), since there are \(c\) times as many PRG targets with the same IV to attack. However, since collisions are unlikely to happen and out of the control of the attacker, having a large number of signatures does not seem to help the attacker here. The \(\mathsf{iv}\) and \(\mathsf{twk}\) are separate inputs of PRG, so multi-target attacks combining different calls and multiple signatures are also prevented.

**10.1.3 Attack Soundness of the ZK Protocol.** Instead of directly recovering the signing key, an attacker may attempt to forge a signature by violating the soundness property of the underlying interactive proof, using an invalid witness with the public key. Soundness is covered in our EU-KO security proof in Theorem 10.30. This proof is tight, up to a small constant factor, and we now explain why the individual terms in the adversary’s advantage do not lead to any effective attacks when our concrete SHA3-based hash functions are modeled as random oracles.

The first two summands in soundness bound of Theorem 10.30, which grow quadratically in the random oracle queries, correspond to finding a collision in a random oracle with at least \(2\lambda\) output bits, which requires around \(2^{\lambda}\) queries to succeed. Since we use SHAKE instead of a random oracle, this is equivalent to a generic collision search on SHAKE. The third summand is related to the leaf commitments. For FAEST, it is \(\tau Q_0 \cdot 2^{2\lambda} \cdot \varepsilon_{\mathsf{uhash}} = \tau Q_0 \cdot 2^{-\lambda}\), which is the probability that a universal hash does not lead to an injective leaf commitment. For a random oracle, any attack boils down to exhaustive search requiring \(2^{\lambda}/\tau \ge 2^{\lambda-5}\) evaluations. For FAEST-EM, we make a stronger assumption (Definition 10.13), which cannot be efficiently verified. We discuss its plausibility in Remark 10.14; in short, we are not aware of a better attack than a collision search. The last summand in the soundness advantage bound is the round-by-round soundness of the proof system. This can only be broken by forcing the output of SHAKE to lie within a set of outputs (i.e. challenges) which is a \(3/2^{\lambda}\) fraction of all outputs. For a random oracle, any attack boils down to exhaustive search requiring \(2^{\lambda}/3 \ge 2^{\lambda-2}\) evaluations. Note that, since SHAKE is more costly to evaluate than AES, none of these attacks are worthwhile

<sup>18</sup> PRG is also used to derive the randomness \(r_i\) in VOLECommit, however, this does not seem to permit a multi-target attack, since there’s no way to verify a guess for \(r_i\) without performing another PRG call.

<!-- PDF page 73 -->

for an attacker compared with directly inverting the one-way function in the public key to recover the secret key. (The advantage term related to pseudorandomness of the one-way function in Theorem 10.30 is due to our proof technique and related to tightly secure signatures following the approach of Katz and Wang [KW03].)

**10.1.4 Multi-User Attacks.** We have also taken steps to ensure that FAEST remains secure in a multi-user setting, where many different signers are using the same signing algorithms but with independently generated public keys. We first consider the setting where an attacker has access to a large number of public keys \(\mathsf{pk}_1, \ldots, \mathsf{pk}_N\), and wishes to recover a single secret key \(\mathsf{sk}_i\). Since each \(\mathsf{pk}_i\) uses an independently sampled \(\mathbf{x}\) in KeyGen, which defines the OWF \(F_{(\cdot)}(\mathbf{x})\), there is no way to perform a multi-target attack (as described above in the single user setting) across all \(N\) OWF instances. Indeed, any attempt at exhaustive search must be based on a value \(\mathbf{x}\) for a specific user, so having multiple instances does not help carry out the attack. Another countermeasure that helps prevent this type of attack is the random IVs sampled for each signature, which again ensure independence of the PRGs used across different signatures and public keys.

Another type of multi-user attack is a *key substitution attack* [MS04], where the attacker is given a signature \(\sigma\) under some public key \(\mathsf{pk}\), and tries to find a signature \(\sigma'\) that verifies under another public key \(\mathsf{pk}'\) for the same message. In FAEST, we avoid this type of attacking by hashing the public key together with the message to obtain the hash \(\mu\). This uniquely binds the public key to each signature, preventing key substitution.

### 10.2 Concrete Analysis of AES as a OWF

The security proof for FAEST relies on the *PRG security* of OWF. The FAEST OWF is AES counter mode encryption of zero. As such, pseudorandom function security is well-tested and implies the PRG security we require. For FAEST-EM, the security of the Even Mansour cipher as a pseudorandom permutation in the ideal permutation model (which also holds in the quantum-accessible ideal permutation model [ABKM22]) implies the PRG security we require, in the same idealized model.

In practice, even though our proofs assume pseudorandomness of these functions, we are not aware of any attack strategy for forging a signature without actually inverting the functions to recover the secret key. Below, we therefore also include some formal analysis of the one-wayness of our two one-way function instantiations.

**10.2.1 AES with Key Expansion.** In [CDG<sup>+</sup>17], Chase et al. formally show that it is possible to use a block cipher, with key size equal to the block size and viewed as a PRF, to instantiate a OWF. Similarly, we show that our \(F\) is a OWF based on it being the concatenation of 1 or more calls to a PRP.

**Lemma 10.1.** If \(P \colon \mathcal{K} \times \mathcal{M} \to \mathcal{M}\) is a PRP, then for all sufficiently high \(\beta < \lvert\mathcal{M}\rvert/2\), \(F((x_0, \ldots, x_{\beta-1}), k) = (P(k, x_0), \ldots, P(k, x_{\beta-1}))\) is a OWF. Concretely, any adversary \(\mathcal{A}\) against the OWF \(F\) can be turned into an adversary \(\mathcal{A}'\) against the PRP \(P\), such that

\[
\mathsf{AdvOWF}^{F}_{\mathcal{A}} \le \left( 1 + B_\beta \frac{\lvert\mathcal{K}\rvert}{\lvert\mathcal{M}\rvert^{\beta}} \right) \mathsf{AdvPRP}^{P}_{\mathcal{A}'} + B_\beta \frac{\lvert\mathcal{K}\rvert}{\lvert\mathcal{M}\rvert^{\beta} \, (\lvert\mathcal{M}\rvert - \beta)_\beta},
\]

where \(B_\beta\) is the \(\beta\)th Bell number and \((x)_y = x(x-1)\cdots(x-y+1)\) is the falling factorial. \(\mathcal{A}'\) makes at most \(2\beta\) queries to the PRP oracle, and takes computation similar to \(\mathcal{A}\) plus an extra \(\beta\) PRP evaluations.

<!-- PDF page 74 -->

*Proof.* We present a sequence of games, and bound how much the advantage can decrease from one game to the next. Each game is a randomized algorithm that interacts with the adversary, then outputs a rational number representing the adversary’s payoff. The advantage is the expected value of the payoff.<sup>19</sup> We will then complete the hybrid proof by bounding the advantage of the final game.

- \(\mathsf{G}_0\): This is the OWF game: \(k \leftarrow \mathcal{K}\) and \(x_i \leftarrow \mathcal{M}\) are all sampled independently, and \(\mathcal{A}\) is given \(x_i\) and \(y_i = P(k, x_i)\) for all \(i\). The game outputs 1 if \(\mathcal{A}\) returns \(k'\) such that \(P(k', x_i) = y_i\) for all \(i\), and 0 otherwise.
- \(\mathsf{G}_1\): Instead of evaluating \(y_i = P(k, x_i)\), sample all \(y_i \leftarrow \mathcal{M}\) uniformly, subject to \(y_i = y_j \iff x_i = x_j\) for all \(i, j\). This change reduces directly to the security of the PRP, because \(k\) is only used for computing the \(y_i\).
- \(\mathsf{G}_2\): Reintroduce the variable \(k\), and again sample it uniformly as \(k \leftarrow \mathcal{K}\). In addition to checking \(P(k', x_i) = y_i\), also require that \(k' = k\). However, have the game output \(\lvert\mathcal{K}\rvert\) instead of 1 when this check succeeds. This change divides the chance of the adversary succeeding by \(\lvert\mathcal{K}\rvert\), but multiplies the payoff on success by the same. Therefore, the advantage is unchanged.
- \(\mathsf{G}_3\): Refactor the game by checking \(P(k, x_i) = y_i\) instead of \(P(k', x_i) = y_i\). If \(k \ne k'\) then the game outputs 0 anyway, so this game behaves identically to the previous.
- \(\mathsf{G}_4\): Again refactor, this time by replacing \(y_i\) with \(P(k, x_i)\) in \(\mathcal{A}\)’s input. Again, the game will output 0 anyway if they are not equal.
- \(\mathsf{G}_5\): Notice that \(y_i\) is only used in the equality checks \(P(k, x_i) = y_i\) for \(i \in [0, \beta)\). Therefore, these checks all succeeding has probability exactly

  \[
  \frac{1}{\lvert\mathcal{M}\rvert \, (\lvert\mathcal{M}\rvert - 1) \cdots (\lvert\mathcal{M}\rvert - \beta' + 1)} = \frac{1}{(\lvert\mathcal{M}\rvert)_{\beta'}},
  \]

  where \(\beta'\) is the number of distinct \(x_i\). Remove these checks and all the \(y_i\), and instead reduce the payoff on success from \(\lvert\mathcal{K}\rvert\) to \(\frac{\lvert\mathcal{K}\rvert}{(\lvert\mathcal{M}\rvert)_{\beta'}}\). The advantage for this game is identical to the previous, because the success probability was multiplied by \((\lvert\mathcal{M}\rvert)_{\beta'}\), but the payoff on success was divided by the same.
- \(\mathsf{G}_6\): So far, the \(x_i\) have all been sampled uniformly. This implies a distribution for the partition defined by which \(x_i\) are equal to each other. In particular, there are \((\lvert\mathcal{M}\rvert)_{\beta'}\) ways to assign \(\beta'\) distinct values from \(\mathcal{M}\) to the \(x_i\), so the probability of each partition with \(\beta'\) classes (i.e., \(\beta'\) distinct values of \(x_i\)) is \(\frac{(\lvert\mathcal{M}\rvert)_{\beta'}}{\lvert\mathcal{M}\rvert^{\beta}}\).

  Instead, first sample a partition uniformly at random, then sample the \(x_i\) to be identical within each class, and distinct between classes. Additionally, change the payoff on success from \(\frac{\lvert\mathcal{K}\rvert}{(\lvert\mathcal{M}\rvert)_{\beta'}}\) to \(B_\beta \frac{\lvert\mathcal{K}\rvert}{\lvert\mathcal{M}\rvert^{\beta}}\), since \(B_\beta\) is the number of partitions of a set of size \(\beta\). This does not change the advantage, because while we have multiplied the chance of selecting each partition with \(\beta'\) classes by \(\frac{\lvert\mathcal{M}\rvert^{\beta}}{(\lvert\mathcal{M}\rvert)_{\beta'} B_\beta}\), we divided the success payoff by the same.

  To summarize the current game, we are now almost back at \(\mathsf{G}_0\). However, there are two changes: \(\mathcal{A}\) now has to output *the correct* key \(k' = k\) to win, not just find another preimage to \(P(k', x_i) = y_i\), and the payoff of winning the game is now \(B_\beta \frac{\lvert\mathcal{K}\rvert}{\lvert\mathcal{M}\rvert^{\beta}}\) instead of 1.
- \(\mathsf{G}_7\): Let \(u_0, \ldots, u_{\beta-1} \in \mathcal{M}\) be distinct, and distinct from all \(x_i\). Instead of checking that \(k' = k\), check that \(P(k', u_i) = P(k, u_i)\) for all \(i\). This can only increase \(\mathcal{A}\)’s advantage, because if \(k' = k\) then \(P(k', u_i) = P(k, u_i)\).

<sup>19</sup>This is a generalization of the usual notion of cryptographic games, which typically only output in \(\{0, 1\}\) and define advantage to be the probability of outputting 1.

<!-- PDF page 75 -->

- \(\mathsf{G}_8\): Like in \(\mathsf{G}_1\), replace the evaluations of \(P(k, x_i)\) with randomly sampled \(y_i \leftarrow \mathcal{M}\), subject to \(y_i = y_j \iff x_i = x_j\). Additionally, replace the evaluations of \(P(k, u_i)\) with \(v_i\), which are sampled as distinct elements of \(\mathcal{M} \setminus (y_0, \ldots, y_{\beta-1})\). This change again reduces to the security of the PRP. The difference in advantage from the previous hybrid is at most \(B_\beta \frac{\lvert\mathcal{K}\rvert}{\lvert\mathcal{M}\rvert^{\beta}}\) times the advantage of the reduction to PRP security, because the payoff of winning has been multiplied by \(B_\beta \frac{\lvert\mathcal{K}\rvert}{\lvert\mathcal{M}\rvert^{\beta}}\).

Finally, we bound the advantage of \(\mathsf{G}_8\). Notice that the adversary can win only when the freshly random values \(v_i\) satisfy \(P(k', u_i) = v_i\). There are at least \((\lvert\mathcal{M}\rvert - \beta)(\lvert\mathcal{M}\rvert - \beta - 1) \cdots (\lvert\mathcal{M}\rvert - 2\beta + 1)\) possibilities for \((v_0, v_1, \ldots, v_{\beta-1})\), so \(\mathcal{A}\) can succeed with probability at most \(\frac{1}{(\lvert\mathcal{M}\rvert - \beta)_\beta}\). The payoff on success is \(B_\beta \frac{\lvert\mathcal{K}\rvert}{\lvert\mathcal{M}\rvert^{\beta}}\), so the advantage of the \(\mathsf{G}_8\) can be at most \(B_\beta \frac{\lvert\mathcal{K}\rvert}{\lvert\mathcal{M}\rvert^{\beta} (\lvert\mathcal{M}\rvert - \beta)_\beta}\).

Totalling the advantage across all steps of the proof gives the stated bound. To construct \(\mathcal{A}'\), randomly select which of the two reductions to run. I.e., with probability \(\frac{\lvert\mathcal{M}\rvert^{\beta}}{\lvert\mathcal{M}\rvert^{\beta} + B_\beta \lvert\mathcal{K}\rvert}\) run the reduction for the change from \(\mathsf{G}_0\) to \(\mathsf{G}_1\), and otherwise use the one for the change from \(\mathsf{G}_7\) to \(\mathsf{G}_8\). \(\square\)

To provide some intuition for why the \(\mathsf{AdvOWF}\) can be greater than the \(\mathsf{AdvPRP}\), note that there are two ways the adversary can win the OWF game. \(\mathcal{A}\) can either find the correct key, or find another key consistent with the OWF output. It is only in the former case that the PRP gets broken.

**10.2.2 AES Without Key Expansion.** The single-key Even–Mansour scheme is a way to construct a block cipher \(F\) from a cryptographic permutation \(\pi\) [DKS12, EM97]. It works by adding a key \(k\) to the input \(z\) (in our case set to 0) and to the output of the permutation, i.e.,

\[
F_k^{\pi}(z) = k + \pi(k + z) \, . \tag{4}
\]

In FAEST we instantiate \(\pi\) with a block cipher such as AES with \(x\) as the key, as described in Section 3.3. As in the previous case, we need it to be a one-way function: given some \((x, y)\) such that \(y = F_k^{\pi}(0)\), it should be difficult to find a \(k'\) such that \(F_{k'}^{\pi}(0) = y\). More formally, the adversary’s advantage in breaking the OWF is the following probability:

\[
\Pr[z \leftarrow \{0,1\}^{\lambda}, k \leftarrow \{0,1\}^{\lambda}, k' \leftarrow A^{\pi}(z, F_k^{\pi}(z)) : F_{k'}^{\pi}(0) = F_k^{\pi}(0)]. \tag{5}
\]

As done in previous work, we consider the single-key variant and model \(\pi\) as an ideal permutation and consider attackers with oracle access to it. The following proof is adapted from a proof of Dobrauning et al. [DKR<sup>+</sup>22]

**Theorem 10.2.** The single-key Even–Mansour construction (Equation (4)) is a secure one-way function, when the permutation \(\pi\) is an ideal random permutation.

*Proof.* The attacker \(\mathcal{A}\) is initialized with \(y\) and has oracle access to \(\pi\). We must show that the probability in Equation (5) is negligible in \(\lambda\) (the key size and block size in bits).

Just before producing an output, \(\mathcal{A}\) has made \(q\) queries to \(\pi\), and has pairs \((k_i, y_i)\) where \(y_i = \pi(k_i)\) for \(i \in [0, q)\). W.l.o.g., we assume that inputs \(k_i\) to \(\pi\) are distinct.

Each query is in exactly one of two cases. In the “consistent case”, \(\mathcal{A}\) learns a consistent key \(k_i\), which means that \(k_i = y - y_i\). In the “inconsistent case”, \(\mathcal{A}\) does not learn a consistent key, but it does learn that both \(k_i\) and \(k_i' = y - y_i\) cannot be consistent keys. To see why also \(k_i'\) cannot be a consistent key in the “inconsistent case”, notice that if it

<!-- PDF page 76 -->

were consistent then

\[
\begin{aligned}
y &= \pi(k_i') + k_i' \\
y &= \pi(k_i') + y - y_i \\
\pi(k_i) &= \pi(k_i') \ ,
\end{aligned}
\]

which is a contradiction since \(\pi\) is a permutation and \(k_i \ne k_i'\).

We need to bound the probability of the “consistent case” occurring. Assume that all past queries have been in the “inconsistent case”. If \(\pi(k_i)\) is queried in the forward direction, then there are two possibilities: either \(k_i = k\), which has probability at most \(1/(2^{\lambda} - 2i)\) because only thing the adversary knows about \(k\) is that \(2i\) possibilities have been eliminated, or \(k_i \ne k\), in which case \(y_i = \pi(k_i)\) is uniform from a set of size \(2^{\lambda} - i - 1\), and so has probability at most \(1/(2^{\lambda} - i - 1)\) of outputting \(y_i = y - k_i\). A similar analysis holds when \(\pi^{-1}(y_i)\) queried, where either \(y_i = y - k\), and so the adversary has guessed \(k\), or otherwise \(k_i = \pi^{-1}(y_i)\) has probability at most \(1/(2^{\lambda} - i - 1)\) of equaling \(y - y_i\). Combine these using a union bound to get

\[
\frac{1}{2^{\lambda} - 2i} + \frac{1}{2^{\lambda} - i - 1} < \frac{2}{2^{\lambda} - 2i - 1}
\]

By possibly adding an extra query, we can makes that \(\mathcal{A}\) always queries \(\pi\) on its output \(k'\). The adversary then wins only when it hits the “correct case” defined above, for some query. Therefore, the adversary wins with probability at most

\[
\begin{aligned}
1 - \prod_{i=0}^{q} (1 - 2/(2^{\lambda} - 2i - 1)) &= 1 - \prod_{i=0}^{q} (2^{\lambda} - 2(i+1) - 1)/(2^{\lambda} - 2i - 1) \\
&= 1 - (2^{\lambda} - 2(q+1) - 1)/(2^{\lambda} - 1) \\
&= 2(q+1)/(2^{\lambda} - 1)
\end{aligned}
\]

\(\square\)

The factor of 2 in the bound may be unexpected. Why can the adversary do better than guessing the correct key \(k\)? To break the OWF, the adversary can either find the correct key \(k\), or another key \(k'\) that is consistent with \(y\). For a random key guess \(k_i\), each of these has probability roughly \(2^{-\lambda}\), so the guess is right with probability roughly \(2 \cdot 2^{-\lambda}\). This is where the factor of 2 comes from.

**10.2.3 Post-quantum security of the single-key Even-Mansour OWF.** It was shown in [ABKM22] that the single-key Even-Mansour construction is a post-quantum-secure block cipher (i.e., a pseudo-random permutation, PRP) when the permutation \(\pi\) is an ideal random permutation. Here, we quote the result from [ABKM22], and use Lemma 10.1 to prove a simple corollary showing that single-key Even-Mansour is a post-quantum-secure one-way function in the same setting. The security bound we prove essentially matches the straight-forward Grover search attack (up to a square root in success probability).

The theorem from [ABKM22], specialized to single-key Even-Mansour, is

**Theorem 10.3 (Special case of Theorem 3 of [ABKM22]).** Let \(\mathcal{A}\) be an adversary making \(q_F\) classical queries to its first oracle and \(q\) quantum queries to its second oracle. Let \(\pi\) and \(\sigma\) be uniformly random \(\lambda\)-bit permutations, and \(k \leftarrow \{0,1\}^{\lambda}\). Then

\[
\begin{aligned}
&\left\lvert \Pr\left[ \mathcal{A}^{F_k^{\pi},\pi}(1^{\lambda}) = 1 \right] - \Pr\left[ \mathcal{A}^{\sigma,\pi}(1^{\lambda}) = 1 \right] \right\rvert \\
&\qquad\qquad \le 10 \cdot 2^{-\lambda/2} \left( q_F \sqrt{q} + q \sqrt{q_F} \right) ,
\end{aligned}
\]

where \(F_k^{\pi}(z) = k + \pi(k + z)\) denotes the single-key Even-Mansour construction using permutation \(\pi\) and key \(k\), and it is understood that \(\mathcal{A}\) has forward and inverse access to its oracles.

<!-- PDF page 77 -->

Plug this bound into Lemma 10.1 with \(m = \lambda\) and \(\beta = 1\).

**Corollary 10.4.** Let \(\mathcal{A}\) be an adversary making \(q\) quantum queries to its uniformly random \(\lambda\)-bit permutation \(\pi\). Each query can be either forward or inverse. Then,

\[
\mathsf{AdvOWF}_{\mathcal{A}^{\pi}} \le 20 \cdot 2^{-(\lambda-1)/2} \left( \sqrt{2q+2} + q + 1 \right) + \frac{1}{2^{\lambda} - 1}.
\]

This shows that \(\varOmega(2^{\lambda/2})\) quantum queries to \(\pi\) are necessary to find an inverse to the single-key Even-Mansour OWF, matching the mentioned Grover search attack.

**10.2.4 Accounting for the Reduced Key Space.** One slight difference between our OWF instantiations and standard uses of AES is that our key space is \(\frac{3}{4}\) the size of the standard, \(\lambda\)-bit key space. Recall that this restriction is needed for the security proof. In FAEST v1, key generation had a stronger restriction on the inputs to each S-box, which further reduced the key space, and was analyzed to reduce the concrete attack costs by 1–2 bits. In FAEST v2, we only lose 0.5 bits of security: an attacker can easily discard the 1/4 of the key space that does not satisfy the constraint, and the remaining 3/4 of the key space is uniformly distributed.

**10.2.5 Security margin of OWF instantiations.** We argued earlier that choosing an AES-based OWF is conservative. Here, we study the security margin of our two OWF instantiations in more detail.

When cryptanalysts cannot break a full version of a block cipher such as AES, variants with a reduced number of rounds are considered. The gap between the number of rounds that can be attacked and the number of rounds of the full version is considered a security margin, a buffer that may help to defend against yet unknown attack vectors.

*Key recovery attacks on AES.* There are no known key-recovery shortcut attacks that work with a single (plaintext, ciphertext) pair except variants of brute-force key search. The best known attack on round-reduced variants of AES in this class is from more than 10 years ago, given by Bouillaguet, Derbez and Fouque [BDF11], applied to 4-round AES and is marginal, costing \(2^{120}\) time and \(2^{80}\) memory.

*Key recovery attacks on EM-AES.* There are no known key-recovery shortcut attacks that work with a single (plaintext, ciphertext) pair except variants of brute-force key search, also not shortcut attacks on variants with less rounds. In absence of key recovery attacks, it is instructive to look at cryptanalytic results on AES that allow to distinguish the fixed-key AES permutation from random. For 5-round AES, a distinguisher [GRR17] that requires \(2^{32}\) (plaintext, ciphertext) pairs and works for any key is known. Subsequently, for a setting giving more possibilities to an attacker, (adaptively chosen ciphertexts) this got improved in [BR19b] and to 6-rounds AES in [BR19a]).

In conclusion, the issue of how the EM and non-EM one-way functions compare for AES in terms of security margin is an interesting open question. Removing the constraint imposed by the OWF (only a single input/output pair available to an attacker) gives an upper bound on the security margin. Using the example of AES-128 with 10 rounds, the best key recovery attacks are on 7 rounds [DFJ13, BR22] (or 8 rounds if time-complexity close to brute-force is included [BKR11]), and the best permutation distinguishers reach up to 6 rounds [GRR17, BR19a].

### 10.3 Preliminaries for Security Reductions

In this subsection, we gather some notation, definitions and helpful lemmata.

<!-- PDF page 78 -->

**10.3.1 Notation** For a function \(F \colon \mathcal{X} \to \mathcal{Y}\), we write \(\mathsf{dom}(F) = \mathcal{X}\) for the *domain* of \(F\), \(\mathsf{cod}(F) = \mathcal{Y}\) for the codomain of \(F\), and \(\mathsf{im}(F) = \{F(x) \mid x \in \mathcal{X}\} \subseteq \mathcal{Y}\) for the *image* of \(F\).

**10.3.2 Standard Hardness Assumptions** Most of our hardness assumptions are related to AES, in particular indistinguishability of AES from a pseudorandom permutation. We do not make the hardness assumptions on the hashes \(\mathsf{H}_0, \ldots, \mathsf{H}_4\) explicit; these are idealized as random oracles in the security proofs. We use the standard notions of computational indistinguishability, pseudorandom functions and pseudorandom permutations.

**Definition 10.5 (Indistinguishability).** Let \(\mathcal{D}_0, \mathcal{D}_1\) be two distributions. Let \(\mathcal{A}\) be an adversary in the following experiment \(\mathsf{ExpDist}_{\mathcal{A}}\):

1. \(x_0 \leftarrow \mathcal{D}_0\), \(x_1 \leftarrow \mathcal{D}_1\), \(b \leftarrow \{0,1\}\),
2. \(b' = \mathcal{A}(1^{\lambda}, x_b)\)
3. Return \(b' = b\).

The distinguishing advantage of \(\mathcal{A}\) is

\[
\mathsf{AdvDist}_{\mathcal{A}}^{\mathcal{D}_0,\mathcal{D}_1} = 2 \cdot \left\lvert \Pr[\mathsf{ExpDist}_{\mathcal{A}}] - \frac{1}{2} \right\rvert = \big\lvert \Pr[b' = 1 \mid b = 0] - \Pr[b' = 1 \mid b = 1] \big\rvert
\]

If \(\mathcal{A}\) is given access to \(Q\) independent samples of \(\mathcal{D}_0\) or \(\mathcal{D}_1\) instead, we write \(\mathsf{AdvDist}_{\mathcal{A}}^{\mathcal{D}_0,\mathcal{D}_1}[Q]\) for the advantage in the respective game. The definition for indistinguishability of oracles (instead of distributions) is analogous.

An efficiently computable function family \(\mathsf{PRF} \colon \mathcal{K}_{\lambda} \times \mathcal{X}_{\lambda} \to \mathcal{Y}_{\lambda}\) where \(\mathcal{K}_{\lambda}\) is the key space is a *pseudorandom function (PRF)* if for a uniform secret key \(\mathbf{k} \leftarrow \mathcal{K}_{\lambda}\), oracle-access to \(\mathsf{PRF}(\mathbf{k}, \cdot)\) is indistinguishable from access to truly random function \(\mathsf{H} \colon \mathcal{X}_{\lambda} \to \mathcal{Y}_{\lambda}\) for any efficient adversary. A *pseudorandom permutation (PRP)* \(\mathsf{PRP} \colon \mathcal{K}_{\lambda} \times \mathcal{X}_{\lambda} \to \mathcal{X}_{\lambda}\) is a PRF such that \(\mathsf{PRP}(\mathbf{k}, \cdot)\) is a permutation for any \(\mathbf{k} \in \mathcal{K}_{\lambda}\).

**10.3.3 IV-based tweakable PRGs** For analysis reasons, we define IV-based tweakable PRG tailored specifically to our construction PRG in Figure 3.6, with block sizes of 128. Then we define and analyze the security of PRG in two aspects: A pseudorandomness notion which is used to prove that VOLECommit is hiding, and a injectivity-type notion which is needed only in FAEST-EM and used to prove that VOLECommit is statistically binding.

**Definition 10.6 (IV-based tweakable PRG).** An IV-based tweakable PRG is an efficient map \(\mathsf{PRG}_m \colon \{0,1\}^{\lambda} \times \{0,1\}^{128} \times \{0,1\}^{32} \to \{0,1\}^{\alpha \cdot 128}\), where \(\alpha \in \mathbb{N}\) and output length \(m = \alpha \cdot 128\).

*Pseudorandomness Notions.* Since our notion of IV-based tweakable PRG is so closely tied to the PRG construction from Figure 3.6, we define two types of security, namely PRP-type and PRF-type security in Definition 10.7, which capture a multi-instance setting where an adversary receives multiple PRG outputs for the same key, under different tweaks (the tweak is viewed as the input to the PRP or PRF). The PRP-type security notion is exactly what is achieved by modeling AES as a pseudorandom permutation. While the PRP/PRF switching lemma could be used to show PRF-type security, this would lead to a poor concrete bound, due to birthday attacks and the fixed block size of 128 in AES. However, by using a divergence-based switching lemma (Corollary 10.10), we can still show PRF-type security in our setting, where signature queries will be limited to \(Q_{\mathsf{sig}} \le 2^{64}\).

<!-- PDF page 79 -->

**Definition 10.7 (PRP-type and PRF-type security of PRG).** Let \(\alpha \in \mathbb{N}\) and let \(\mathsf{PRG}_m \colon \{0,1\}^{\lambda} \times \{0,1\}^{128} \times \{0,1\}^{32} \to \{0,1\}^{\alpha \cdot 128}\) be a deterministic polynomial-time algorithm with output length \(m = \alpha \cdot 128\) (not necessarily \(\mathsf{PRG}\) from Figure 3.6). Let \(\mathcal{A}\) be a \(T\)-query adversary in the following PRP-type game:

- For \(k \leftarrow \{0,1\}^{\lambda}\), \(\mathsf{iv} \leftarrow \{0,1\}^{128}\).
- Sample \(b \leftarrow \{0,1\}\), set \(\mathsf{RP} = \{\}\) as an empty associative array and let \(B = \emptyset\).
- Run \(b' \leftarrow \mathcal{A}^{\mathsf{PRG}^b}(\mathsf{iv})\) where \(\mathcal{A}\) is limited to \(T\) oracle queries and
  - \(\mathsf{PRG}^0(k, \mathsf{iv}, \mathsf{twk})\): Output \(\mathsf{PRG}_m(k, iv, \mathsf{twk})\)
  - \(\mathsf{PRG}^1(k, \mathsf{iv}, \mathsf{twk})\): If \(\mathsf{RP}[\mathsf{twk}] = \bot\): For \(i = [1, \alpha]\) sample \(y_i \leftarrow \{0,1\}^{128} \setminus B\), and set \(B := B \cup \{y_i\}\). Set \(\mathsf{RP}[\mathsf{twk}] = (y_1 \Vert \ldots \Vert y_{\alpha})\) and output \(\mathsf{RP}[\mathsf{twk}]\).
- Output 1 (win) if \(b = b'\), else 0 (lose).

Let \(p\) be the probability that \(\mathcal{A}\) wins the game. The advantage \(\mathsf{AdvPRP}_{\mathcal{A}}^{\mathsf{PRG}_m}[T]\) of \(T\)-query adversary against the PRP-type security of the (IV-based tweakable) PRG \(\mathsf{PRG}\) is defined as

\[
\mathsf{AdvPRP}_{\mathcal{A}}^{\mathsf{PRG}_m}[T] = \lvert 2p - 1 \rvert \, .
\]

Define the PRF-type game which is identical to the above, except that we implement a (lazy sampled) random function \(\mathsf{RF}\) instead of the random permutation \(\mathsf{RF}\). We write \(\mathsf{AdvPRG}_{\mathcal{A}}^{\mathsf{PRG}_m}[T] = \lvert 2p - 1 \rvert\) to denote the respective advantage for PRF-type security.

Definition 10.7 imposes a stronger requirement on \(\mathsf{PRG}\) than strictly necessary for our proofs. Namely, we let the adversary choose the tweaks freely, while in our construction, the tweaks are dependent on the GGM layer and fixed.

*Remark 10.8 (PRP-type security).* It is easy to see that our PRG constructed in Figure 3.6 satisfies PRP-type security of Definition 10.7 by a straightforward reduction to PRP security of \(\mathsf{AES}\) with \(\alpha T\) queries. (Observe that (by definition of AddToUpperWord and \(\mathsf{AES\text{-}CTR}\)) we never query \(\mathsf{AES}\) on the same input, hence we get \(\alpha T\) distinct queries and thus random blocks.)

To deal with PRF-type security, we argue with \(\infty\)-divergence in the following.

**10.3.4 Divergence Analysis for PRF-type Security.** By construction, AES is a pseudorandom *permutation* (PRP), yet we want to treat it as a pseudorandom *function* (PRF). Naively, switching from a random permutation to a random function is distinguishable with advantage about \(Q^2/D\) for domain size \(D\). Since our domain would be \(\{0,1\}^{128}\), i.e., 128bit block (as specified by \(\mathsf{AES}\)), we could not prove higher than 128bit security, even when limited to \(2^{64}\) signatures overall. Fortunately, this is just a proof artefact and easily resolved by using suitable proof technique, such as the “H-coefficient” method or “Renyi divergence”. Namely, we have the following facts.

**Lemma 10.9 (\(\infty\)-divergence).** Let \(X\) and \(Y\) be random variables with values in a set \(\varOmega\) and countable support. Let \(\rho := \sup_{\omega \in \varOmega} \frac{\Pr[X=\omega]}{\Pr[Y=\omega]}\), where \(0/0 := 0\) and \(t/0 := \infty\) for any \(t > 0\). For any function \(f \colon \varOmega \to \mathbb{R}_{\ge 0}\) we have

\[
\mathbb{E}[f(X)] \le \rho \cdot \mathbb{E}[f(Y)]
\]

In particular, for any event \(E \subseteq \varOmega\), we have

\[
\Pr[X \in E] \le \rho \cdot \Pr[Y \in E]
\]

Note that \(D_{\infty}(X \Vert Y) := \log(\rho)\) is called \(\infty\)-divergence or Rényi divergence of order \(\infty\).

<!-- PDF page 80 -->

*Proof.* We have by definition of \(\rho\) and since \(f \ge 0\) that

\[
\begin{aligned}
\mathbb{E}[f(X)] &= \sum_{\omega \in \varOmega} \Pr[X = \omega] \cdot f(\omega) \\
&= \sum_{\omega \in \varOmega} \frac{\Pr[X = \omega]}{\Pr[Y = \omega]} \cdot \Pr[Y = \omega] \cdot f(\omega) \\
&\le \sum_{\omega \in \varOmega} \rho \cdot \Pr[Y = \omega] \cdot f(\omega) \\
&= \rho \cdot \mathbb{E}[f(Y)]
\end{aligned}
\]

which proves the first claim. The second follows since \(\Pr[X \in E] = \mathbb{E}[f(X)]\) for the predicate \(f(\omega) = [\omega \in E] \in \{0,1\}\). \(\square\)

**Corollary 10.10.** Let \(\mathcal{X}\) be a set of size \(N\) and let \(n \in \mathbb{N}\) with \(n \le N\). Let \(\mathcal{A} \colon \mathcal{X}^n \to \{0,1\}\) be any function. Let \(R\) be the uniform distribution on \(\mathcal{X}^n\) and let \(P\) be the distribution of \(n\) uniform samples without replacement from \(\mathcal{X}\). Then we have

\[
\Pr[\mathcal{A}(P) = 1] \le e^{\frac{n(n-1)}{N}} \Pr[\mathcal{A}(R) = 1]
\]

*Proof.* By Lemma 10.9, it suffices to show \(\frac{\Pr[P=x]}{\Pr[R=x]} \le e^{\frac{n(n-1)}{N}}\). Since \(\Pr[P = x] \le \frac{1}{N \cdot (N-1) \cdot \ldots \cdot (N-n+1)}\) and \(\Pr[R = x] = \frac{1}{N^n}\), we have to show

\[
\frac{N^n}{(N \cdot (N-1) \cdot (N-n+1))} = \left( \prod_{i=1}^{n-1} \left( 1 - \frac{i}{N} \right) \right)^{-1} \overset{(?)}{\le} e^{\frac{n(n-1)}{N}}.
\]

When \(n - 1 \le 0.79N\), this follows directly from the bound \(e^{-x} \le 1 - x/2\) for \(\frac{x}{2} \in [0, 0.79]\). To handle general \(n \le N\), we need a more technical argument. First, we take logarithms to express the claim to prove as

\[
\sum_{i=1}^{n-1} \ln\left( 1 - \frac{i}{N} \right) \overset{(?)}{\ge} -\frac{n(n-1)}{N}. \tag{6}
\]

Observe that \(f(x) = \ln(1-x)\) is concave and monotone decreasing over \([0,1)\) (since \(f'(x) = -\frac{1}{1-x} < 1\), and \(f''(x) = -(1-x)^{-2} < 0\)). Dividing the sum by \(N\), we can interpret it as a right-sided Riemann sum which approximates an integral over \(f\) with \(n{-}1\) rectangles of width \(1/N\). Let \(g(x) := -f(x)\) so that \(g(x)\) is a monotone increasing function over \([0,1)\). Let \(S_L := \frac{1}{N} \cdot \sum_{i=0}^{n-2} g(\frac{i}{N})\) and \(S_R := \frac{1}{N} \cdot \sum_{i=1}^{n-1} g(\frac{i}{N})\) denote the left-sided and right-sided Riemann sums bounding the integral: \(S_L \le \int_0^{\frac{n-1}{N}} g(x) \, \mathrm{d}x \le S_R\). Note that the difference between the Riemann sums is exactly \(S_R - S_L = \frac{1}{N} \cdot g(\frac{n-1}{N}) - \frac{1}{N} \cdot g(\frac{0}{N}) = \frac{1}{N} \cdot g(\frac{n-1}{N})\) by construction as \(g(0) = 0\). Thus we arrive at the inequality

\[
\frac{1}{N} \cdot \sum_{i=1}^{n-1} g\left( \frac{i}{N} \right) = S_R = S_L + \frac{1}{N} \cdot g\left( \frac{n-1}{N} \right) \le \int_0^{\frac{n-1}{N}} g(x) \, \mathrm{d}x + \frac{1}{N} \cdot g\left( \frac{n-1}{N} \right).
\]

Plugging in \(g(x) = -\ln(1-x)\) and simplifying the resulting lower bound, we find

\[
\begin{aligned}
\frac{1}{N} \cdot \sum_{i=1}^{n-1} \ln\left( 1 - \frac{i}{N} \right) &\ge \int_0^{\frac{n-1}{N}} \ln(1-x) \, \mathrm{d}x + \frac{1}{N} \cdot \ln\left( 1 - \frac{n-1}{N} \right) \\
&= \Big[ -(1-x) \cdot \ln(1-x) - x \Big]_0^{\frac{n-1}{N}} + \frac{1}{N} \cdot \ln\left( 1 - \frac{n-1}{N} \right) \\
&= -\left( 1 - \frac{n-1}{N} \right) \cdot \ln\left( 1 - \frac{n-1}{N} \right) - \frac{n-1}{N} + \frac{1}{N} \cdot \ln\left( 1 - \frac{n-1}{N} \right) \\
&= -\left( 1 - \frac{n}{N} \right) \cdot \ln\left( 1 - \frac{n-1}{N} \right) - \frac{n-1}{N}.
\end{aligned}
\]

<!-- PDF page 81 -->

Multiplying Equation (6) by \( \frac{1}{N} \) and using the above bound, it suffices to show that

\[
-\left(1 - \frac{n}{N}\right) \cdot \ln\left(1 - \frac{n-1}{N}\right) - \frac{n-1}{N} \overset{(?)}{\ge} -\frac{n(n-1)}{N^2}. \tag{7}
\]

First, suppose that \( n = N \). Then the claim holds because \( (1 - \frac{n}{N}) = 0 \) and \( \frac{n-1}{N} = \frac{n(n-1)}{N^2} \). Now assume \( n < N \). Then we can rewrite Equation (7) as

\[
-\ln\left(1 - \frac{n-1}{N}\right) \overset{(?)}{\ge} \frac{1}{\left(1 - \frac{n}{N}\right)} \left(-\frac{n(n-1)}{N^2} + \frac{n-1}{N}\right) = \frac{n-1}{N}.
\]

From the inequality \( -\ln(1-x) \ge x \) for \( x < 1 \), the above claim follows for all \( n < N \). This proves Equation (6) and completes the proof. \(\square\)

In particular, we can use Corollary 10.10 to switch outputs of PRGs in the GGM tree to truly random outputs. Then, they can serve as random seeds for the next GGM application.

*Remark 10.11 (Hybrids with \(\infty\)-divergence).* For a sequence of hybrids \( \mathsf{H}_0, \mathsf{H}_1, \ldots, \mathsf{H}_n \), where \( \Pr[\mathsf{H}_{i-1} = 1] \le \rho_i \cdot \Pr[\mathsf{H}_i = 1] + \varepsilon_i \), with \( \rho_i \ge 1 \) and \( \varepsilon_i \ge 0 \), we find

\[
\begin{aligned}
\Pr[\mathsf{H}_0 = 1] &\le \big(\prod_{j=1}^{n} \rho_j\big) \cdot \Pr[\mathsf{H}_n = 1] + \sum_{i=1}^{n} \Big(\prod_{j=1}^{i-1} \rho_j\Big) \cdot \varepsilon_i \\
&\le \big(\prod_{j=1}^{n} \rho_j\big) \cdot \Big(\Pr[\mathsf{H}_n = 1] + \sum_{i=1}^{n} \varepsilon_i\Big)
\end{aligned}
\]

This is the analogue to the usual hybrid argument.

We are now ready to prove PRF-type security of the PRG.

**Lemma 10.12.** Let \( \beta \in \mathbb{N} \) and let \( \mathsf{PRG}_m \colon \{0,1\}^\lambda \times \{0,1\}^{128} \times \{0,1\}^{32} \to \{0,1\}^{\beta \cdot 128} \) be a deterministic polynomial-time algorithm with \( m = \beta \cdot 128 \). Let \( \mathcal{A} \) be a \( T \)-query adversary for PRF-type security of \( \mathsf{PRG} \) (Definition 10.7). Let \( \mathsf{G}_{\mathsf{PRP}} \) denote the output of \( \mathcal{A} \) in the real PRP-type game and \( \mathsf{G}_{\mathsf{RP}} \) (resp. \( \mathsf{G}_{\mathsf{RF}} \)) be the output in the ideal PRP-type game (resp. PRF-type). Then it holds that

\[
\Pr[\mathsf{G}_{\mathsf{PRP}} = 1] \le e^{\beta^2 T^2 / 2^{128}} \cdot \Pr[\mathsf{G}_{\mathsf{RF}} = 1] + \mathsf{AdvPRP}^{\mathsf{PRG}_m}_{\mathcal{A}}[T].
\]

*Proof.* Let \( \mathsf{G}_{\mathsf{RP}} \) denote the ideal PRP-type game. Then

\[
\Pr[\mathsf{G}_{\mathsf{PRP}} = 1] \le \Pr[\mathsf{G}_{\mathsf{RP}} = 1] + \mathsf{AdvPRP}^{\mathsf{PRG}_m}_{\mathcal{A}}[T]
\]

follows by definition. By an application of Corollary 10.10, switching the sampling of blocks without replacement to sampling of blocks with replacement (i.e., truly at random) and therefore to \( \mathsf{G}_1 \), leads to

\[
\Pr[\mathsf{G}_{\mathsf{RP}} = 1] \le e^{\beta^2 T^2 / 2^{128}} \cdot \Pr[\mathsf{G}_{\mathsf{RF}} = 1].
\]

\(\square\)

*Non-standard collision resistance.* While we rely on injectivity of universal hashing in \( \mathsf{FAEST} \) under parameter choices which statistically guarantee this, we make a more aggressive assumption for \( \mathsf{FAEST\text{-}EM} \). The assumption is a strengthening of collision resistance, which asserts that it is hard to even *find an image* for which a *collision exists*, i.e. for which two or more preimages exist. Note that the adversary does not need to output the *preimages*, their existence suffices.

<!-- PDF page 82 -->

**Definition 10.13 (Almost injective PRG).** Let \( \mathsf{PRG}(k, \mathsf{iv}, \mathsf{twk}) \) be a (IV-based tweakable) PRG, where \( k \in \mathcal{K}_\lambda = \{0,1\}^\lambda \), \( \mathsf{iv} \in \mathcal{I}_\lambda \), and \( \mathsf{twk} \in \mathcal{T}_\lambda \). Consider the following game, parameterized by \( Q_{\mathsf{out}} \):

1. The adversary outputs outputs \( \mathsf{iv} \in \mathcal{I}_\lambda \) together with \( Q_{\mathsf{out}} \) tuples \( (\mathsf{twk}_j, y_j)_{j \in [1..Q_{\mathsf{out}}]} \).
2. If for any \( j \), there exists \( \mathbf{k} \ne \mathbf{k}' \) in \( \mathcal{K}_\lambda \) such that \( \mathsf{PRG}(\mathbf{k}, \mathsf{iv}, \mathsf{twk}_j) = \mathbf{y}_j = \mathsf{PRG}(\mathbf{k}', \mathsf{iv}, \mathsf{twk}_j) \), output \( 1 \) (success). Else output \( 0 \).

We define the advantage of \( \mathcal{A} \) in the game as

\[
\mathsf{AdvInj}^{\mathsf{PRG}}_{\mathcal{A}}[Q_{\mathsf{out}}] = \Pr[\text{The game outputs } 1].
\]

We say that \( \mathsf{PRG} \) is almost injective if for any polynomial-time adversary and polynomial \( Q_{\mathsf{out}} \), the advantage \( \mathsf{AdvInj}^{\mathsf{PRG}}_{\mathcal{A}}[Q_{\mathsf{out}}] \) is negligible.

Observe that the adversary must produce an element \( y_j \) for which a collision exists to win in Definition 10.13. Since it seems hard to tell if an image \( y_j \) has at more than one preimage, without *knowing* more than one preimages of it (i.e. a collision), the assumption seems plausible.

As a sanity check, we consider a simple attacks on Definition 10.13 for the \( \mathsf{PRG} \) constructed in Figure 3.6 under heuristic simplifications.

*Remark 10.14 (Heuristic).* We model \( \mathsf{AES} \) as an ideal cipher and assume a bound \( Q_{\mathsf{AES}} \) on ideal cipher queries. The map \( \mathsf{PRG} \colon \{0,1\}^\lambda \to \{0,1\}^{2\lambda} \) with \( \mathsf{PRG}(\mathbf{k}, \mathsf{iv}) = (\mathsf{AES.Enc}(\mathbf{k}, \mathsf{iv}), \ldots, \mathsf{AES.Enc}(\mathbf{k}, \mathsf{AddToLowerWord}(\mathsf{iv}, h))) \) is a random oracle in \( \mathbf{k} \) for fixed \( \mathsf{iv} \) (where \( h = 2\lambda/128 \), see Figure 3.6). We heuristically ignore the correlations caused by tweak \( \mathsf{twk} \) and counter \( i \) acting on the same IV space via \( \mathsf{AddToUpperWord} \) and \( \mathsf{AddToLowerWord} \) respectively. Moreover, we heuristically treat ideal cipher queries and PRG queries as the same. This heuristic is partly justified by the PRG construction; ideal cipher encryption queries can be recovered by running \( \mathsf{PRG} \). We note however, that it is not clear if *decryption queries* could somehow be exploited for improved attacks; we ignore them.

Next, we focus on a naive strategies an adversary could follow: Let \( m = 2^\lambda \), \( n = 2^{2\lambda} \). Sticking to single IV chosen in advance, and mounting a mix of birthday attack and guessing via \( Q_{\mathsf{out}} \) images \( \mathbf{y}_j \). The birthday attack part is straightforward. By focusing on a single \( \mathsf{iv} \), the probability of collision with \( Q_{\mathsf{AES}} \) \( \mathsf{PRG} \) queries is less than \( \frac{Q^2_{\mathsf{AES}}}{n} \). Note that, importantly, in this case the adversary *knows* for certain that it found a \( \mathbf{y} \) with multiple preimages. On the other hand, as long as no collisions occurred, all images are the “same”, namely, random distinct elements. Thus, it may as well output a random subset of \( Q_{\mathsf{out}} \) of these \( \mathbf{y} \)s. The probability of success in that case is the same for each subset, and is given by \( 1 - (1 - \frac{Q_{\mathsf{out}}}{n})^{m - Q_{\mathsf{AES}}} \le \frac{Q_{\mathsf{out}}(m - Q_{\mathsf{AES}})}{n} \). In summary, the success probability of this strategy is upper-bounded by \( \frac{Q^2_{\mathsf{AES}}}{n} + \frac{Q_{\mathsf{out}}(m - Q_{\mathsf{AES}})}{n} = \frac{Q_{\mathsf{AES}}(Q_{\mathsf{AES}} - Q_{\mathsf{out}})}{n} + \frac{Q_{\mathsf{out}} \cdot m}{n} \).

### 10.4 Bounding the Preimages of \(\mathsf{H}_4\)

In our EU-CMA proof, we will need to use a preimage bound on the hash function \( \mathsf{H}_4 \), which is used to derive \( \mathsf{iv} = \mathsf{H}_4(\mathsf{iv}^{\mathsf{pre}} \Vert \mu) \), where \( \mu \) is the hash of the message and public key.

**Definition 10.15.** Let \( h : \{0,1\}^{128+2\lambda} \to \{0,1\}^{128} \). We say \( h \) is \( K \)-preimage bounded if for every \( \mu \in \{0,1\}^{2\lambda} \) and \( v \in \{0,1\}^{128} \),

\[
\big\lvert \{ x \in \{0,1\}^{128} : \mathsf{H}_4(x \Vert \mu) = v \} \big\rvert \le K.
\]

<!-- PDF page 83 -->

**Lemma 10.16 (Preimage-bounds for \( H \colon [M] \times [N] \to [M] \)).** Let \( M, N \in \mathbb{N} \) and let \( H \colon [M] \times [N] \to [M] \) be a random oracle. Let \( K \in \mathbb{N} \) and let \( \mathsf{Fail} \) be the event over the random choice of \( H \), that

\[
\exists n \in [N] : \ \ \lvert \{ x \in [M] : \mathsf{H}_4(x \Vert \mu) = v \} \rvert > K
\]

which means that for some \( n \in [N] \), the function \( x \mapsto H(x, n) \) fails to be at most \( K \)-to-one. Then

\[
\Pr[\mathsf{Fail}] \ \le \ \frac{M \cdot N}{(K+1)!} \ \le \ M \cdot N \cdot \Big(\frac{e}{K+1}\Big)^{K+1},
\]

*Proof.* Observe that for each \( n \in [N] \), the functions \( H_n \coloneqq H(\cdot, n) \) are i.i.d. as a uniform \( G \colon [M] \to [M] \). Thus, we first bound

\[
\Pr[\exists y \in [M] \colon \big\lvert G^{-1}(x) \big\rvert > K].
\]

Towards this, fix some \( y \in [M] \) and observe that \( \big\lvert G^{-1}(y) \big\rvert > K \) means that there is *some* subset of \( K + 1 \) elements of \( [M] \) that all map to \( y \). Therefore,

\[
\Pr[\big\lvert G^{-1}(y) \big\rvert > K] \le \binom{M}{K+1} M^{-(K+1)} \le \frac{M^{K+1}}{(K+1)!} M^{-(K+1)} = \frac{1}{(K+1)!}
\]

where we used \( \binom{n}{k} \le n^k / k! \) in the second inequality. Taking a union bound over \( y \in [M] \), we find

\[
\Pr[\exists y \in [M] \colon \big\lvert G^{-1}(x) \big\rvert > K] \le \frac{M}{(K+1)!}. \tag{8}
\]

The probability \( p \) that some \( H_n \) is not \( K \)-to-one is the same for each \( n \in [N] \), since all \( H_n \) are i.i.d. as \( G \), by a union bound

\[
\Pr[\mathsf{Fail}] \le Np \le \frac{MN}{(K+1)!} \le MN \Big(\frac{e}{K+1}\Big)^{K+1}
\]

where the penultimate inequality follows by Equation (8), and the final inequality by \( (n+1)! \ge (n/e)^n \). \(\square\)

**Lemma 10.17 (Uniform distribution under at most \( K \)-to-one function).** Let \( \mathcal{X}, \mathcal{Y} \) be finite and let \( F \colon \mathcal{X} \to \mathcal{Y} \) be at most \( K \)-to-one, i.e., for any \( y \in \mathcal{Y} \), the number of preimages of \( y \) satisfies \( \lvert \{ x \in [L] \colon F(x) = y \} \rvert \le K \). Then for any \( y \in \mathcal{X} \), we have for uniformly random \( x \leftarrow \mathcal{X} \) that

\[
\Pr[f(x) = y] \le \frac{K}{\lvert \mathcal{X} \rvert}
\]

*Proof.* Since \( \big\lvert f^{-1}(y) \big\rvert \le K \) and \( x \) is uniform, we get \( \Pr[f(x) = y] = \Pr[x \in f^{-1}(y)] \le \frac{K}{\lvert \mathcal{X} \rvert} \). \(\square\)

**Corollary 10.18 (\( \mathsf{H}_4 \) is preimage bounded).** Let \( \mathsf{H}_4 \colon \{0,1\}^{128+2\lambda} \to \{0,1\}^{128} \) be modelled as a random oracle and let \( K \in \mathbb{N} \). Then, \( \mathsf{H}_4 \) is \( K \)-preimage bounded, except with probability at most \( 2^{2\lambda+128}/(K+1)! \), which is \( \le 2^{-\lambda} \) for \( K = K_{\max} \coloneqq \lambda \).

\[
\Pr[\mathsf{H}_4 \text{ is not } K\text{-preimage bounded}] \ \le \ \frac{2^{2\lambda+128}}{(K+1)!} \ \le \ 2^{2\lambda+128} \Big(\frac{e}{K+1}\Big)^{K+1}.
\]

Moreover, this is \( \le 2^{-\lambda} \) for any \( K \ge \frac{3\lambda+128}{\log_2(3\lambda+128) - \log_2 e - \log_2 \log_2(3\lambda+128)} - 1 \). In particular, \( K \ge \lambda \ge 128 \) satisfies this.

<!-- PDF page 84 -->

*Proof.* The first claim follows immediately from Lemma 10.16 after setting \( N = 2^{2\lambda} \) and \( M = 2^{128} \). For the claim of \( 2^{-\lambda} \), when \( K + 1 = \frac{3\lambda+128}{\log_2(3\lambda+128) - \log_2 e - \log_2 \log_2(3\lambda+128)} \), then we have

\[
\begin{aligned}
\log_2 \frac{K+1}{e} &= \log_2(3\lambda+128) - \log_2(e) - \log_2\Big(\log_2(3\lambda+128) - \log_2 e - \log_2 \log_2(3\lambda+128)\Big) \\
&\ge \log_2(3\lambda+128) - \log_2(e) - \log_2 \log_2(3\lambda+128) \\
K+1 &= \frac{3\lambda+128}{\log_2(3\lambda+128) - \log_2 e - \log_2 \log_2(3\lambda+128)} \\
&\ge \frac{3\lambda+128}{\log_2 \frac{K+1}{e}}.
\end{aligned}
\]

It can be checked that \( K + 1 \ge e \), so we have that \( \Big(\frac{K+1}{e}\Big)^{K+1} \) is increasing. Therefore,

\[
\Big(\frac{K+1}{e}\Big)^{K+1} \ge \Big(\frac{K+1}{e}\Big)^{\frac{3\lambda+128}{\log_2 \frac{K+1}{e}}} = 2^{3\lambda+128},
\]

and so \( 2^{2\lambda+128} \Big(\frac{e}{K+1}\Big)^{K+1} \le 2^{-\lambda} \). \(\square\)

### 10.5 Properties of \(\mathsf{VOLECommit}\)

#### 10.5.1 Binding

We first argue that commitments are binding, by showing that there is an extractor algorithm that is allowed to observe random oracle queries, and will successfully extract all complete responses to which the adversary can later open with high probability. The analysis is similar to [BBD<sup>+</sup>23, Sec. 3.1], with the main differences being that: (1) Instead of analyzing the vector commitments \( \mathsf{BAVC} \) directly, we analyze the \( \mathsf{VOLECommit} \) and \( \mathsf{VOLEReconstruct} \) algorithms which use them. Thus, we show the binding property on the signer’s complete reconstructed VOLE responses, rather than the original vectors committed using \( \mathsf{VC} \) (even though these are also still binding). By arguing security for our specific construction, we also avoid the security loss incurred by generic reductions in [BBD<sup>+</sup>23]. (2) We allow for the extractor to be *unbounded*. This is possible since we will reduce to *soundness* instead of knowledge for the Fiat–Shamir transformation.

Throughout this subsection, \( \mathsf{H}_5 \) is a fixed public function independent of the later protocol challenges. We also set \( \mathbb{K} \coloneqq \mathbb{F}_{2^\lambda} \) and define the set of field challenges \( \mathcal{D}_{\varDelta} \coloneqq \{ \mathsf{ToField}(\mathbf{W}_{\mathrm{crt}} \varDelta'; \lambda) : \varDelta' \in \mathbb{F}_2^{\lambda - w_{\mathsf{grind}}} \} \).

**Lemma 10.19 (Extractable Binding of VOLE Commitment).** Consider the following extractable binding game for \( (\mathsf{VOLECommit}, \mathsf{VOLEReconstruct}) \), a stateful adversary \( \mathcal{A} \) and a straightline extractor \( \mathsf{Ext} \):

1. Commit-Phase: Let \( \mathcal{C} = \{\} \) be an empty associative array and set \( t \coloneqq 0 \).
    - (a) Set \( t \leftarrow t + 1 \) and let \( \mathbf{C} = (\mathsf{com}, \mathbf{c}_1, \ldots, \mathbf{c}_{\tau-1}, \mathbf{c}_{\mathsf{mult}}, \mathsf{iv}^{\mathsf{pre}}, \mu) \leftarrow \mathcal{A}^{\mathsf{H}_0, \mathsf{H}_1, \mathsf{H}_4}(\mathtt{commit}) \).
    - (b) \( \mathbf{S} = \mathsf{Ext}^{\mathsf{H}_0, \mathsf{H}_1, \mathsf{H}_4}(\mathcal{L}_0, \mathcal{L}_1, \mathsf{com}, \mathbf{c}_1, \ldots, \mathbf{c}_{\tau-1}, \mathbf{c}_{\mathsf{mult}}, \mathsf{iv}^{\mathsf{pre}}, \mu) \), where \( \mathcal{L}_b \) is a set \( \{(x_i, \mathsf{H}_b(x_i))\} \) of query-response pairs from queries \( \mathcal{A} \) made to the random oracle \( \mathsf{H}_b \).
    - (c) Set \( \mathcal{C}[t] = (\mathbf{C}, \mathbf{S}) \). If \( \mathbf{S} = \bot \), then set \( \mathbf{S} \coloneqq \emptyset \), equivalently, \( \emptyset \) is the graph of the everywhere-\(\bot\) partial response function.
    - (d) \( \mathcal{A} \) can choose to go to Step 1a or it outputs \( (t^*, \mathsf{chall}_3, \mathsf{decom}_I) \) where \( t^* \in [1..t] \) and the game continues below.
2. Decommitment-Phase: Set

\[
\begin{aligned}
(\mathbf{C}, \mathbf{S}) &\coloneqq \mathcal{C}[t^*] \\
\mathbf{C} &\coloneqq (\mathsf{com}, \mathbf{c}_1, \ldots, \mathbf{c}_{\tau-1}, \mathbf{c}_{\mathsf{mult}}, \mathsf{iv}^{\mathsf{pre}}, \mu) \\
\mathsf{iv} &\coloneqq \mathsf{H}_4(\mathsf{iv}^{\mathsf{pre}} \Vert \mu) \\
\mathsf{rec} &\coloneqq \mathsf{VOLEReconstruct}^{\mathsf{H}_0, \mathsf{H}_1}(\mathsf{chall}_3, \mathsf{decom}_I, \mathbf{c}_1, \ldots, \mathbf{c}_{\tau-1}, \mathbf{c}_{\mathsf{mult}}, \mathsf{iv}, \hat{\ell}; \mathtt{param}, \mathtt{param}_{\mathsf{VOLE}})
\end{aligned}
\]

<!-- PDF page 85 -->

3. If \( \mathsf{rec} = \bot \) then output \( 0 \) (failure).
4. Otherwise, parse \( \mathsf{rec} = (\overline{\mathsf{com}}, \mathbf{Q}, (\overline{\mathbf{q}}_m)_{m \in [0..n_{\mathsf{mask}})}, \varDelta) \).
5. Output \( 0 \) (failure) if
    - (a) \( \mathsf{com} \ne \overline{\mathsf{com}} \) (i.e., verifier rejects), or
    - (b) \( (\varDelta, (\mathbf{Q}, \overline{\mathbf{q}}_0, \ldots, \overline{\mathbf{q}}_{n_{\mathsf{mask}}-1})) \in \mathbf{S} \) (extraction correct)
6. Output \( 1 \) (success) otherwise.

Suppose \( \mathcal{A} \) makes at most \( Q_0, Q_1 \) queries to the oracles \( \mathsf{H}_0, \mathsf{H}_1 \), respectively, and at most \( Q_C \) commitment attempts. Assume also that \( \tau > 1 \) and \( n_{\mathsf{leafcom}} N_i > 2 \) for every \( i \in [0..\tau) \). Moreover, suppose that, immediately before outputting the tuple \( (t^*, \mathsf{chall}_3, \mathsf{decom}_I) \), \( \mathcal{A} \) executes the complete specified \( \mathsf{VOLEReconstruct} \) algorithm on this opening and the selected first-message components, including all calls to \( \mathsf{H}_0 \) and \( \mathsf{H}_1 \). These calls are included in \( Q_0 \) and \( Q_1 \), respectively, and \( \mathcal{A} \) outputs \( \bot \) if reconstruction returns \( \bot \). There is a deterministic (unbounded) straightline extractor \( \mathsf{Ext} \) such that the advantage of \( \mathcal{A} \) in the above game is at most

\[
\frac{(Q_1 + Q_C)^2}{2^{2\lambda}} + \frac{\tau(Q_0 + Q_C)}{2^\lambda}.
\]

For \( \mathsf{FAEST\text{-}EM} \), there is a deterministic (unbounded) straightline extractor \( \mathsf{Ext} \) such that the advantage is at most

\[
\frac{(Q_1 + Q_C)^2}{2^{2\lambda}} + \sum_{t=1}^{Q_C} \mathsf{AdvInj}^{\mathsf{PRG}_{2\lambda}}_{\mathcal{B}_t}[L] \le \frac{(Q_1 + Q_C)^2}{2^{2\lambda}} + Q_C \max_t \mathsf{AdvInj}^{\mathsf{PRG}_{2\lambda}}_{\mathcal{B}_t}[L].
\]

The running time of every \( \mathcal{B}_t \) is roughly that of \( \mathcal{A} \). The IV-based tweakable PRG \( \mathsf{PRG}_{2\lambda} \) is defined in Figure 3.6, where we restrict the tweak domain to \( [L-1, L+\tau-1] \).

In both variants, for every indexed attempt \( t \), writing \( \mathbf{S}_t \) for the set stored in \( \mathcal{C}[t] \), there is a partial response function

\[
\mathsf{Resp}_t : \mathcal{D}_{\varDelta} \longrightarrow \mathbb{K}^{\ell + n_{\mathsf{mask}}} \cup \{\bot\},
\]

fixed when \( \mathsf{Ext} \) is run in the Commit-Phase, such that \( \mathbf{S}_t = \{ (\varDelta, \mathsf{Resp}_t(\varDelta)) : \mathsf{Resp}_t(\varDelta) \ne \bot \} \) and \( \lvert \mathbf{S}_t \rvert \le 2^{\lambda - w_{\mathsf{grind}}} \).

Intuitively, Lemma 10.19 asserts that extraction succeeds unless \( \mathcal{A} \) cheats by breaking collision or preimage resistance of the random oracle, or some parsed leaf commitment is consistent with two distinct induced seeds; the probability of the latter case is bounded separately in the lemma and it gives the advantage bounds in the lemma. The extractor will brute-force some preimage and thus be inefficient. This will be unproblematic for \( \mathsf{FAEST} \) since the binding property will be statistical and the proof system will be statistically sound.

Note that \( \mathcal{A} \) chooses the challenge \( \mathsf{chall}_3 \), hence it can cheat in the sense that only an opening for some \( \varDelta_i \) is “known” to \( \mathcal{A} \), i.e. the (extracted) commitment cannot be opened for any other challenge than certain \( \varDelta_i \). However, as long as the extractor’s response set contains the complete reconstructed response, this does not constitute a success for the adversary as the adversary only wins if the opened response is not in the extracted set.

*Remark 10.20.* The requirement that \( \mathcal{A} \) checks its purported decommitment can be removed by replacing a non-conforming adversary \( \mathcal{A}' \) with \( \mathcal{A} \) where this check is added. Due to this change, the maximal number of queries \( Q_0 \) (resp. \( Q_1 \)) to \( \mathsf{H}_0 \) (resp. \( \mathsf{H}_1 \)) increases to at most \( Q_0 + 1 \) (resp. \( Q_1 + \tau + 1 \)), which for concrete security makes almost no difference, since \( Q_0, Q_1 \gg \tau \).

<!-- PDF page 86 -->

*Remark 10.21.* Lemma 10.19 is a multi-challenge setting, i.e., the adversary may submit several first messages during the Commit-Phase, and the extractor stores a separate response graph \( \mathbf{S}_t \) for every indexed attempt \( t \). This allows a reduction to extract every attempt without guessing in advance which one the adversary will later open. If an accepted opening is inconsistent with its stored response graph, the reduction selects that attempt for the Decommitment-Phase and wins the binding game. An extractor output \( \mathbf{S}_t = \emptyset \) does not by itself constitute a binding violation, since the adversary may never open that attempt or its eventual opening may be rejected. A further timing issue is that a structural \( \mathsf{H}_1 \)-preimage which was absent when \( \mathbf{S}_t \) was fixed might be queried later, before the adversary supplies its opening. The marker query made by the extractor ensures that any such late preimage, or any alternative preimage, triggers the random-oracle graph bad event. Consequently, except with the probability already bounded in the lemma, every subsequently accepted opening belongs to the response graph stored for its indexed attempt.

We use following lemma to simplify the proof of Lemma 10.19.

**Lemma 10.22 (Random oracle graph game).** Let \( H \colon \{0,1\}^* \to \mathcal{Y} \) be a random oracle and consider following game with an adversary \( \mathcal{A} \). The game keeps track of a directed graph \( G = (V, E) \), initially empty, and proceeds as follows: The adversary can (repeatedly) query \( H \) at some \( x \). Let \( H(x) = y \).

- If \( y \in V \) but there is no edge \( (x', y) \in E \), then the adversary wins. (Preimage)
- If an edge \( (x', y) \in E \) exists with \( x' \ne x \), then the adversary wins. (Collision)
- Else, add nodes \( x \) and \( y \) to \( V \) and add an edge \( e = (x, y) \) from \( x \) to \( y \) to \( E \).

Let \( \mathcal{A} \) be an adversary which makes at most \( Q \) queries to \( H \). Then the probability that \( \mathcal{A} \) wins is bounded by

\[
Q^2 / \left\lvert \mathcal{Y} \right\rvert .
\]

*Proof of Lemma 10.22.* The chances for \( \mathcal{A} \) to win with a query to \( H \) (if it has not yet won) are at most \( \frac{\lvert V \rvert}{\lvert \mathcal{Y} \rvert} \). Namely, the conditions on no edge to \( y \) or an existing edge to \( y \) separate \( V \) into two disjoint sets: Let \( V' \) be the set of nodes with no edges pointing to them. Let \( V'' \) be the set of nodes with edges pointing to them (that is, images under \( H \)). The adversary wins if a fresh query \( x \) yields an edge to a node \( y \) in \( V' \) (the case \( \nexists x' \colon (x', y) \in E \)), or if \( x \) yields another edge to a node in \( V'' \) (the case \( \exists x' \colon (x', y) \in E \wedge x \ne x' \)). (The former is a preimage attack, the latter is a collision attack.) Clearly, the chances that the former happens are at most \( \frac{\lvert V' \rvert}{\lvert \mathcal{Y} \rvert} \) and the chances that the latter happens are \( \frac{\lvert V'' \rvert}{\lvert \mathcal{Y} \rvert} \), and since \( V' \) and \( V'' \) are disjoint, the chances that either happens is \( \frac{\lvert V \rvert}{\lvert \mathcal{Y} \rvert} \).

Since the set \( V \) grows by at most 2 nodes per query, we can bound the success probability of \( \mathcal{A} \) by

\[
\sum_{i=1}^{Q} \frac{2 \cdot (i-1)}{\lvert \mathcal{Y} \rvert} \le \frac{Q^2}{\lvert \mathcal{Y} \rvert}.
\]

\(\square\)

*Proof of Lemma 10.19.* We first analyze the straightline extractor for \( \mathsf{FAEST} \). At the end of the proof, we explain the modifications required for \( \mathsf{FAEST\text{-}EM} \). The core of the proof is the extraction of the \( \mathsf{BAVC} \) commitment \( \mathsf{com} \), i.e., the induced seeds \( \mathsf{sd}_{i,j} \). Transforming the seeds, given \( (\mathsf{chall}_3, \mathbf{c}_1, \ldots, \mathbf{c}_{\tau-1}, \mathbf{c}_{\mathsf{mult}}, \mathsf{iv}) \) to the VOLE output \( \mathbf{Q} \) and the blindings \( \overline{\mathbf{q}}_m \) is simply post-processing of the opening.

We define the straightline extractor \( \mathsf{Ext} \): for the indexed attempt under consideration, \( \mathsf{Ext} \) first sets \( \mathsf{iv} \coloneqq \mathsf{H}_4(\mathsf{iv}^{\mathsf{pre}} \Vert \mu) \) and queries \( \mathsf{uhash} = \mathsf{H}_0(\mathsf{iv}) \). It then looks through the list of queries \( \mathcal{L}_1 \) as follows.

<!-- PDF page 87 -->

1. Find a preimage \( (h_0 \Vert \ldots \Vert h_{\tau-1}) \) of \( \mathsf{com} \) under \( \mathsf{H}_1 \). If there is no unique preimage, i.e., there are none or multiple preimages, immediately output \( \bot \).
2. For each \( i \in [0..\tau) \):
    - (a) Find a preimage \( (\mathsf{com}_{i,0}, \ldots, \mathsf{com}_{i,N_i-1}) \) of \( h_i \) under \( \mathsf{H}_1 \), where \( N_i = 2^k \) if \( i < \tau_1 \) and \( 2^{k-1} \) otherwise (cf. Table 5.1). If there is no unique preimage, i.e., there are none or multiple preimages, immediately output \( \bot \).
    - (b) For each \( j \in [0..N_i) \), compute by exhaustive search the set

      \[
      \begin{aligned}
      \mathsf{SeedPre}_{\mathsf{iv},i,\mathsf{uhash}}(\mathsf{com}_{i,j}) \coloneqq \{ & s \in \{0,1\}^\lambda : \\
      & \exists r \in \{0,1\}^\lambda \text{ such that} \\
      & \mathsf{LeafCommit}(r, \mathsf{iv}, i+L-1, \mathsf{uhash}) = (s, \mathsf{com}_{i,j}) \}.
      \end{aligned}
      \]

      If this set is empty, set \( \mathsf{sd}_{i,j} = \bot \). If it contains one element, store that induced seed as \( \mathsf{sd}_{i,j} \). If it contains two distinct induced seeds, immediately return \( \emptyset \).

Then, for each of the \( i \in [0, \tau) \) VOLEs generated in Step 3 of \( \mathsf{VOLECommit} \), \( \mathsf{Ext} \) distinguishes following cases:

- Case 1 (All seeds found): If all \( (\mathsf{sd}_{i,j})_{j \in [0..N_i)} \) are not \( \bot \) for \( i \), then \( \mathsf{Ext} \) computes

  \[
  (\mathbf{u}^*_i, \mathbf{v}^*_{i,0}, \ldots, \mathbf{v}^*_{i,d_i-1}) \coloneqq \mathsf{ConvertToVOLE}(\mathsf{sd}_{i,0}, \ldots, \mathsf{sd}_{i,N_i-1}, \mathsf{iv}, i+2^{31}; \hat{\ell})
  \]

  and sets \( \varDelta^*_i = \bot \).
- Case 2 (Missing one seed): If a single seed is missing, say \( \mathsf{sd}_{i,j^*} = \bot \), then \( \mathsf{Ext} \) sets \( \varDelta^*_i = j^* \) and, as in \( \mathsf{VOLEReconstruct} \), computes \( (\delta^*_{i,0}, \ldots, \delta^*_{i,d_i-1}) \coloneqq \mathsf{BitDec}(\varDelta^*_i, d_i) \) and

  \[
  (\mathbf{u}^*_i, \mathbf{q}'_{i,0}, \ldots, \mathbf{q}'_{i,d_i-1}) \coloneqq \mathsf{ConvertToVOLE}(\bot, \mathsf{sd}_{i,1 \oplus \varDelta^*_i}, \ldots, \mathsf{sd}_{i,(N_i-1) \oplus \varDelta^*_i}, \mathsf{iv}, i+2^{31}; \hat{\ell}).
  \]

  It then sets \( \mathbf{v}^*_{i,a} \coloneqq \mathbf{q}'_{i,a} + \delta^*_{i,a} \mathbf{u}^*_i \), for every \( a \in [0..d_i) \).
- Case 3 (Missing multiple seeds): If two or more seeds are \( \bot \), say \( \mathsf{sd}_{i,j^*_1} = \bot = \mathsf{sd}_{i,j^*_2} \) for \( j^*_1 \ne j^*_2 \), then \( \mathsf{Ext} \) outputs \( \bot \).

Let \( \mathbf{S} \) be an initially empty set, we have that the extracted \( \overline{\mathbf{q}}_m \) may depend on the choice of \( \varDelta \). Thus, for every choice of \( \varDelta' \in \mathbb{F}_2^{\lambda - w_{\mathsf{grind}}} \) we now run the following steps:

1. Compute \( \varDelta \coloneqq \mathsf{ToField}(\mathbf{W}_{\mathrm{crt}} {\cdot} \varDelta', \lambda) \) and set \( \varDelta' = (\delta_{0,0}, \ldots, \delta_{0,d_0-1}, \ldots, \delta_{\tau-1,0}, \ldots, \delta_{\tau-1,d_{\tau-1}-1}) \).
2. For each \( i \in [0..\tau) \) set \( \varDelta_i \coloneqq \mathsf{NumRec}(d_i, (\delta_{i,0}, \ldots, \delta_{i,d_i-1})) \). If \( \bot \ne \varDelta^*_i \) and \( \varDelta^*_i \ne \varDelta_i \) then skip to the next \( \varDelta' \).
3. For each \( i \in [0..\tau) \), set

   \[
   \mathbf{Q}_i(\varDelta_i) \coloneqq [\mathbf{v}^*_{i,0} \ \cdots \ \mathbf{v}^*_{i,d_i-1}] + [\delta_{i,0} \mathbf{u}^*_i \ \cdots \ \delta_{i,d_i-1} \mathbf{u}^*_i].
   \]

   If \( i \ge 1 \), apply the public correction only to the witness rows:

   \[
   \mathbf{Q}_i(\varDelta_i) \vert_{[0..\ell)} \leftarrow \mathbf{Q}_i(\varDelta_i) \vert_{[0..\ell)} + [\delta_{i,0} \mathbf{c}_i \ \cdots \ \delta_{i,d_i-1} \mathbf{c}_i].
   \]

4. Generate \( \mathbf{Q} \) by setting

   \[
   \mathbf{Q}_{\mathsf{bin}} = \big( [\mathbf{Q}_0(\varDelta_0) \cdots \mathbf{Q}_{\tau-1}(\varDelta_{\tau-1})] \vert_{[0..\ell)} \big) \cdot \mathbf{W}^\top_{\mathrm{crt}}
   \]

   and

   \[
   \mathbf{Q} \coloneqq \big( \mathsf{ToField}(\mathbf{Q}_{\mathsf{bin}}[j], \lambda) \big)_{j \in [0..\ell)}.
   \]

<!-- PDF page 88 -->

5. In addition, for each \( m \in [0..n_{\mathsf{mask}}), i \in [0..\tau) \), set

   \[
   \tilde{\mathbf{r}}'_{m,i} \coloneqq \mathsf{ToBits}\Big( \sum_{t=0}^{d_i-1} x^t \cdot \mathsf{ToPoly}\big(\mathbf{Q}_i(\varDelta_i)[\ell + m \cdot d_0 + t]; d_i\big) \bmod M_i(x); d_i \Big)
   \]

   and compute the Free-XOR wire labels as

   \[
   (\mathbf{a}'_0, \cdots, \mathbf{a}'_{\lambda - w_{\mathsf{grind}} - 1}) \coloneqq [\mathbf{Q}_0(\varDelta_0) \cdots \mathbf{Q}_{\tau-1}(\varDelta_{\tau-1})] \vert_{[0..\lambda)}.
   \]

6. For all \( e \in [0..n_{\mathsf{mult}}) \), set \( \gamma_e = \mathbf{G}[e] \cdot \varDelta' \) and \( L'_e = \bigoplus_{j \,:\, \mathbf{G}[e][j]=1} \mathbf{a}'_j \). This allows the extractor to compute \( \boldsymbol{h}_e = \mathsf{H}_5(\mathsf{iv}, e, L'_e) \).
7. For all \( e \in [0..n_{\mathsf{mult}}) \) and \( m \in [0..n_{\mathsf{mask}}) \), compute

   \[
   \tilde{q}_{m,e} \coloneqq \boldsymbol{h}_e[m] \oplus \gamma_e \cdot \mathbf{c}_{\mathsf{mult}}[m, e].
   \]

8. Finally, for each \( m \in [0..n_{\mathsf{mask}}) \), compute

   \[
   \bar{\mathbf{q}}_m \coloneqq \mathsf{ToField}\Big( \mathbf{W}_{\mathrm{tree}} \cdot (\tilde{\mathbf{r}}'_{m,0} \Vert \cdots \Vert \tilde{\mathbf{r}}'_{m,\tau-1})^\top \oplus \mathbf{W}_{\mathrm{gate}} \cdot (\tilde{q}_{m,0}, \ldots, \tilde{q}_{m,n_{\mathsf{mult}}-1})^\top, \lambda \Big).
   \]

9. Add \( (\varDelta, (\mathbf{Q}, \overline{\mathbf{q}}_0, \ldots, \overline{\mathbf{q}}_{n_{\mathsf{mask}}-1})) \) to \( \mathbf{S} \).

The CRT property of \( \mathbf{W}_{\mathrm{crt}} \) implies that \( \varDelta' \mapsto \mathsf{ToField}(\mathbf{W}_{\mathrm{crt}} \varDelta'; \lambda) \) is injective, so \( \mathbf{S} \) is the graph of a partial function from \( \mathcal{D}_{\varDelta} \) to \( \mathbb{K}^{\ell + n_{\mathsf{mask}}} \), and \( \lvert \mathbf{S} \rvert \le 2^{\lambda - w_{\mathsf{grind}}} \). This describes the output of \( \mathsf{Ext} \).

Finally, to invoke Lemma 10.22 later, we add the following actions to \( \mathsf{Ext} \) if extraction failed:

- If extraction failed because the preimage for \( \mathsf{com} \) in Step 1, or the preimage for some \( h_i \) in Step 2, was missing, let \( x \) be the missing value, namely \( x = \mathsf{com} \) in the former case and \( x = h_i \) in the latter, query \( \mathsf{H}_1(x) \), and only then return \( \emptyset \).

Note that \( \mathsf{Ext} \) will make at most one query to \( \mathsf{H}_1 \) per indexed attempt, and hence at most \( Q_C \) such queries in total.

To analyse \( \mathsf{Ext} \), we first consider the graph from the game in Lemma 10.22 and define by \( \mathsf{Fail}_1 \) the failure event that, during the extractable binding game, a preimage attack or a collision attack succeeded in the random oracle graph for \( \mathsf{H}_1 \).

Consider the whole binding game as an adversary to the random oracle graph game in Lemma 10.22. If \( \mathsf{Fail}_1 \) occurs, this adversary wins the random oracle graph game: either a collision is found, or an accepted opening supplies a preimage for a value \( x \) which was missing at extraction time. In the latter case, the additional query \( \mathsf{H}_1(x) \) made by \( \mathsf{Ext} \) inserted \( x \) as a node, so the later preimage triggers the preimage or collision condition of Lemma 10.22.

As a consequence, failing to look up \( \mathsf{com} \) or \( h_i \) can trigger an extra query to \( \mathsf{H}_1 \) by \( \mathsf{Ext} \). By assumption, \( \mathcal{A} \) has already run \( \mathsf{VOLEReconstruct} \) on its purported opening, so the final reconstruction in the game only repeats stored \( \mathsf{H}_1 \) queries and need not be forwarded as fresh queries to the random oracle graph game. Including the adversary’s \( Q_1 \) queries and the at most \( Q_C \) queries, Lemma 10.22 therefore gives

\[
\Pr[\mathsf{Fail}_1] \le (Q_1 + Q_C)^2 / 2^{2\lambda}.
\]

As a second step, let \( \mathsf{Fail}_{\mathsf{uhash}} \) be the event that, for one of the indexed attempts, some fixed \( i \in [0..\tau) \), and a leaf commitment \( c \) parsed by the extractor, the set \( \mathsf{SeedPre}_{\mathsf{iv},i,\mathsf{uhash}}(c) \) contains two distinct induced seeds. Observe that hash \( \mathsf{LeafHash} \) (used in \( \mathsf{LeafCommit} \) to hash \( (\mathsf{sd}, \mathbf{x}_1) \)) is \( \varepsilon_{\mathsf{uhash}} \)-almost universal for \( \varepsilon_{\mathsf{uhash}} = 2^{-3\lambda} \). For fixed \( (\mathsf{iv}, i) \), the \( 2^\lambda \) possible

<!-- PDF page 89 -->

roots produce at most \( 2^\lambda \) inputs \( (\mathsf{sd}, \mathbf{x}_1) \) to \( \mathsf{LeafHash} \). If two roots induce distinct seeds but the same leaf commitment, their \( \mathsf{LeafHash} \) inputs are distinct and collide; roots that induce the same seed do not cause extraction ambiguity. Since \( \mathsf{uhash} \) is a random oracle output and thus is independent of the hashed inputs, a union bound over pairs of roots shows that, for fixed \( (\mathsf{iv}, i) \), an induced-seed ambiguity occurs with probability less than \( 2^{-\lambda} \). The extractor queries \( \mathsf{H}_0(\mathsf{iv}) \) once for every indexed attempt, so at most \( Q_0 + Q_C \) IVs are used. A union bound over those IVs and all \( \tau \) choices of \( i \) gives

\[
\Pr[\mathsf{Fail}_{\mathsf{uhash}}] < \tau (Q_0 + Q_C) \cdot 2^{-\lambda}.
\]

In the following, we analyze the extraction conditioned on \( \neg\mathsf{Fail} \) where \( \mathsf{Fail} = \mathsf{Fail}_1 \vee \mathsf{Fail}_{\mathsf{uhash}} \). Consequently, whenever the extractor does not know a required \( \mathsf{H}_1 \)-preimage the game will not later encounter one, and no leaf commitment encountered in the game has two distinct induced seeds. We observe the following:

- \( \mathsf{com} \) has at most one \( \mathsf{H}_1 \)-preimage \( (h_0 \Vert \ldots \Vert h_{\tau-1}) \) .
- \( h_i \) has at most one \( \mathsf{H}_1 \)-preimage \( (\mathsf{com}_{i,0}, \ldots, \mathsf{com}_{i,N_i-1}) \) encountered in the game, for \( i \in [0, \tau) \).
- \( \mathsf{com}_{i,j} \) uniquely determines its induced seed if such a seed exists.<sup>20</sup>

Indeed, an accepted \( \mathsf{BAVC} \) opening reveals an induced seed for every \( j \neq \varDelta_i \). If exactly one induced seed was missing during extraction, acceptance therefore forces that leaf to be the hidden leaf, so \( \varDelta_i = \varDelta_i^* \); if two or more induced seeds were missing, every choice of \( \varDelta_i \) would reveal at least one missing seed and no opening could be accepted. Thus, it is only possible for \( \mathcal{A} \) to open \( \mathsf{com} \) successfully (i.e., \( \mathsf{com} = \overline{\mathsf{com}} \neq \bot \)) if the resulting \( \varDelta_i \) is arbitrary when \( \varDelta_i^* = \bot \) and satisfies \( \varDelta_i = \varDelta_i^* \) otherwise.

Hence, if \( \mathsf{Fail} \) does not occur, every accepted opening respects the extracted missing-seed restrictions. If two or more induced seeds were missing for some instance \( i \), no opening for that instance is accepted. Therefore, for every accepted opening, it remains to distinguish the following two cases for each \( i \in [0..\tau) \):

- If \( \varDelta_i^* = \bot \), then all induced seeds of instance \( i \) were extracted (Case 1). For the challenge \( \varDelta_i \) appearing in the opening, Proposition 5.2 shows that the evaluator’s columns

  \[
  \mathbf{v}^*_{i,a} + \delta_{i,a}\mathbf{u}^*_i, \quad a \in [0..d_i),
  \]

  are exactly the columns obtained by the missing-seed execution of \( \mathsf{ConvertToVOLE} \) in \( \mathsf{VOLEReconstruct} \).
- If \( \varDelta_i^* \neq \bot \), then exactly one induced seed was missing (Case 2). Acceptance forces the corresponding leaf to be hidden, and therefore \( \varDelta_i = \varDelta_i^* \) and \( \delta_{i,a} = \delta^*_{i,a} \) for every \( a \in [0..d_i) \). By \( \mathbf{v}^*_{i,a} := \mathbf{q}'_{i,a} + \delta^*_{i,a}\mathbf{u}^*_i \), it follows that

  \[
  \mathbf{v}^*_{i,a} + \delta_{i,a}\mathbf{u}^*_i = \mathbf{q}'_{i,a} + \delta^*_{i,a}\mathbf{u}^*_i + \delta_{i,a}\mathbf{u}^*_i = \mathbf{q}'_{i,a},
  \]

  where the last equality uses \( \delta_{i,a} = \delta^*_{i,a} \) and the fact that the computation is over characteristic two. These are exactly the columns obtained by the same missing-seed execution of \( \mathsf{ConvertToVOLE} \) in \( \mathsf{VOLEReconstruct} \).

Thus, in both cases, the extractor and \( \mathsf{VOLEReconstruct} \) obtain the same small-VOLE matrices. Then they apply the same witness-row corrections, CRT lift, mask-row computations, and \( \mathsf{H}_5/\mathbf{c}_{\mathsf{mult}} \) gate computations to the same public values. The \( \mathsf{Ext} \) complete response is \( (\mathbf{Q}, \overline{\mathbf{q}}_0, \ldots, \overline{\mathbf{q}}_{n_{\mathsf{mask}}-1}) \). So we have that

\[
\big(\varDelta, (\mathbf{Q}, \overline{\mathbf{q}}_0, \ldots, \overline{\mathbf{q}}_{n_{\mathsf{mask}}-1})\big) \in \mathbf{S},
\]

<sup>20</sup> Note that attacks on the GGM tree, i.e., on \( \mathsf{PRG} \), are not possible here, as the GGM tree is only used to compress the decommitment for \( \mathsf{BAVC.Reconstruct} \). The checks and extraction rely only on \( (\mathsf{sd}_{i,j}, \mathsf{com}_{i,j}) = \mathsf{LeafCommit}(\ldots) \), in the notation of \( \mathsf{BAVC.Reconstruct} \).

<!-- PDF page 90 -->

and extraction succeeds. Combining the two bad-event bounds gives the claimed bound for \( \mathsf{FAEST} \).

<span style="color:magenta">Now, we explain the changes required for \( \textcolor{magenta}{\mathsf{FAEST\text{-}EM}} \). Essentially, we can apply the exact same argument, except that we reduce to almost injectivity (Definition 10.13) to ensure that extraction of the challenge commitments succeeds. The \( \textcolor{magenta}{\mathsf{FAEST\text{-}EM}} \) extractor omits the query to \( \textcolor{magenta}{\mathsf{H}_0} \) and, in Step 2b, instead computes</span>

\[
\textcolor{magenta}{\mathsf{SeedPre}^{\mathsf{FAEST\text{-}EM}}_{\mathsf{iv},i}(c) := \Big\{ r \in \{0,1\}^\lambda : \mathsf{PRG}(r, \mathsf{iv}, i+L-1; 2\lambda) = c \Big\} .}
\]

<span style="color:magenta">It stores \( \textcolor{magenta}{\bot} \) if this set is empty, stores its unique root if it is a unique element, and returns \( \textcolor{magenta}{\emptyset} \) if it contains two distinct roots. It then uses the same three cases and the same response computation as above, with these roots as the induced seeds. Thus the \( \textcolor{magenta}{\mathsf{Fail}_{\mathsf{uhash}}} \) analysis and all \( \textcolor{magenta}{\mathsf{H}_0} \) calls made by the extractor are omitted in the \( \textcolor{magenta}{\mathsf{FAEST\text{-}EM}} \) branch.</span>

<span style="color:magenta">Here the induced seed output by \( \textcolor{magenta}{\mathsf{LeafCommit}} \) is the root \( \textcolor{magenta}{r} \) itself, so one leaf commitment has two distinct induced seeds precisely when it has two distinct PRG preimages. For each indexed attempt \( \textcolor{magenta}{t} \), construct an almost-injectivity adversary \( \textcolor{magenta}{\mathcal{B}_t} \) by simulating the binding game through attempt \( \textcolor{magenta}{t} \) and parsing the correctly typed top-level and lower-level \( \textcolor{magenta}{\mathsf{H}_1} \) preimages available at that point. The adversary \( \textcolor{magenta}{\mathcal{B}_t} \) outputs the corresponding IV \( \textcolor{magenta}{\mathsf{iv}_t} \) and retains every parsed tuple \( \textcolor{magenta}{(i+L-1, \mathsf{com}_{i,j})} \), padding with allowed tweaks and arbitrary outputs if necessary to obtain exactly \( \textcolor{magenta}{L} \) tuples. It never performs the extractor’s exhaustive PRG inversion. Every induced-seed ambiguity encountered by the extractor in attempt \( \textcolor{magenta}{t} \) is therefore among the outputs of \( \textcolor{magenta}{\mathcal{B}_t} \) and makes it win the game of Definition 10.13. A union bound over the at most \( \textcolor{magenta}{Q_C} \) indexed attempts replaces the \( \textcolor{magenta}{\mathsf{Fail}_{\mathsf{uhash}}} \) term by \( \textcolor{magenta}{\sum_{t=1}^{Q_C} \mathsf{AdvInj}^{\mathsf{PRG}_{2\lambda}}_{\mathcal{B}_t}[L]} \), as claimed. Each \( \textcolor{magenta}{\mathcal{B}_t} \) has running time roughly that of \( \textcolor{magenta}{\mathcal{A}} \). \( \textcolor{magenta}{\square} \)</span>

#### 10.5.2 Hiding

Next, we show that \( \mathsf{VOLECommit} \) is hiding.

*Remark 10.23 (\( \mathsf{BAVC} \) opening aborts).* Observe that \( \mathsf{BAVC.Open} \) aborts for certain challenges \( I = (\varDelta_0, \ldots, \varDelta_{\tau-1}) \). These aborts depend solely on \( I \), and are independent from \( \mathsf{decom} \). In particular, it is efficiently verifiable if a choice \( I \) causes an abort.

**Lemma 10.24 (\( \mathsf{VOLECommit} \) is multi-hiding).** Let \( \mathsf{H}_0, \mathsf{H}_1, \mathsf{H}_4, \mathsf{H}_5 \) be random oracles. Consider the following multi-hiding experiment for \( \mathsf{VOLECommit}^{\mathsf{H}_0,\mathsf{H}_1,\mathsf{H}_5} \) and adversary \( \mathcal{A} \), that makes at most \( Q_4 \) queries to \( \mathsf{H}_4 \) and at most \( Q_5 \) queries to \( \mathsf{H}_5 \) before its final invocation of \( \mathcal{O}_{b^*} \), defined for some arbitrary \( \hat{\ell} = \ell + n_{\mathsf{mask}} \cdot d_0 \) and \( \mathtt{param} \), such that \( (\tau+1)2^k < 2^{31} \) (cf. Table 5.1).

1. Sample \( b^* \leftarrow \{0,1\} \) and set \( j = 1 \), \( \mathsf{fail} = 0 \).
2. \( b \leftarrow \mathcal{A}^{\mathsf{H}_0,\mathsf{H}_1,\mathsf{H}_4,\mathsf{H}_5,\mathcal{O}_{b^*}}(1^\lambda) \), where \( \mathcal{O}_{b^*} \) is defined below.
3. If \( \mathsf{fail} = 1 \), output \( 0 \) (failure). Else output \( b \).

We jointly define oracles \( \mathcal{O}_0 \) and \( \mathcal{O}_1 \) as follows: On its \( j \)-th invocation with \( \mu^j \in \{0,1\}^{2\lambda} \), oracle \( \mathcal{O}_{b^*}(\mu^j) \) does the following:

1. \( r^j \leftarrow \{0,1\}^\lambda \), \( \mathsf{iv}^{\mathsf{pre},j} \leftarrow \{0,1\}^{128} \)
2. \( \mathsf{iv}^j \leftarrow \mathsf{H}_4(\mathsf{iv}^{\mathsf{pre},j} \Vert \mu^j) \)
3. \( (\mathsf{com}^j, \mathsf{decom}^j, \mathbf{c}^j_1, \ldots, \mathbf{c}^j_{\tau-1}, \mathbf{c}^j_{\mathsf{mult}}, \mathbf{u}^j, \mathbf{V}^j, (\bar{\mathbf{u}}^j_m, \bar{\mathbf{v}}^j_m)_{m\in[0..n_{\mathsf{mask}})}) := \mathsf{VOLECommit}(r^j, \mathsf{iv}^j, \hat{\ell}; \mathtt{param}, \mathtt{param}_{\mathsf{VOLE}}) \), where, if \( b^* = 1 \), the \( \mathsf{H}_5 \) calls used to compute \( \mathbf{c}^j_{\mathsf{mult}} \) and \( \bar{\mathbf{v}}^j_m \) are deferred until the programming step below.
4. Sample \( \mathsf{chall}^j_3 \leftarrow \{0,1\}^{\lambda-w_{\mathsf{grind}}} \times 0^{w_{\mathsf{grind}}} \) uniformly, conditioned on \( \mathsf{BAVC.Open} \) not aborting for \( I^j = (\varDelta^j_0, \ldots, \varDelta^j_{\tau-1}) := \mathsf{DecodeAllChall}_3(\mathsf{chall}^j_3; \mathtt{param}) \) (cf. Remark 10.23).
5. \( \mathsf{decom}^j_{I^j} := \mathsf{BAVC.Open}(\mathsf{decom}^j, I^j) \)

<!-- PDF page 91 -->

6. Define

   \[
   \begin{aligned}
   &(\widehat{\mathbf{c}}^j_1, \ldots, \widehat{\mathbf{c}}^j_{\tau-1}, \widehat{\mathbf{u}}^j, (\widehat{\bar{\mathbf{u}}}^j_m)_{m\in[0..n_{\mathsf{mask}})}) \\
   &\quad = \begin{cases} (\mathbf{c}^j_1, \ldots, \mathbf{c}^j_{\tau-1}, \mathbf{u}^j, (\bar{\mathbf{u}}^j_m)_{m\in[0..n_{\mathsf{mask}})}) & \text{if } b^* = 0 \\ \text{random in } (\mathbb{F}_2^\ell)^\tau \times \mathbb{F}_{2^\lambda}^{n_{\mathsf{mask}}} & \text{if } b^* = 1 \end{cases}
   \end{aligned}
   \]

   Set \( \widehat{\mathbf{c}_{\mathsf{mult}}}^j := \mathbf{c}^j_{\mathsf{mult}} \) if \( b^* = 0 \). If \( b^* = 1 \), sample \( \widehat{\mathbf{c}_{\mathsf{mult}}}^j[\cdot, e] \leftarrow \mathbb{F}_2^{n_{\mathsf{mask}}} \) for \( e \in [0..n_{\mathsf{mult}}) \), set \( \widehat{\mathbf{c}_{\mathsf{mult}}}^j[\cdot, e] := 0^{n_{\mathsf{mask}}} \) for \( e \in [n_{\mathsf{mult}}..\bar{n}_{\mathsf{mult}}) \), and program \( \mathsf{H}_5(\mathsf{iv}^j, e, L_e^{\gamma^j_e \oplus 1}) := \widehat{\mathbf{c}_{\mathsf{mult}}}^j[\cdot, e] \oplus \mathsf{H}_5(\mathsf{iv}^j, e, L_e^{\gamma^j_e}) \oplus (f_e(\widehat{\bar{\mathbf{u}}}^j_m))_{m\in[0..n_{\mathsf{mask}})} \), where \( \gamma^j_e \) is as in \( \mathsf{VOLEReconstruct} \) (line 24),<sup>21</sup> except if \( L_e^{\gamma^j_e} = L_e^{\gamma^j_e \oplus 1} \), \( \mathcal{A} \) previously queried \( (\mathsf{iv}^j, e, L_e^{\gamma^j_e \oplus 1}) \) or a previous loop (with \( j' < j \)) queried or programmed it. If programming fails, set \( \mathsf{fail} := 1 \) (so the experiment eventually outputs \( 0 \) (failure)).
7. Let \( \mathsf{out} := ((\widehat{\mathbf{c}}^j_i)_{i\in[1..\tau)}, \widehat{\mathbf{c}_{\mathsf{mult}}}^j, \widehat{\mathbf{u}}^j, (\widehat{\bar{\mathbf{u}}}^j_m)_m, \mathsf{decom}^j_{I^j}, \mathsf{chall}^j_3, \mathsf{com}^j, \mathsf{iv}^{\mathsf{pre},j}) \).
8. Update counter \( j := j + 1 \).
9. Return \( \mathsf{out} \).

Write \( \mathsf{PRG}_{\mathsf{len}(s)} = \mathsf{PRG}(s; \mathsf{len}) \) and \( \beta = \frac{\lambda}{128} \). Set \( b_{\mathsf{hi}} := \lceil n_{\mathsf{mask}} w_{\mathsf{grind}}/128 \rceil \) and \( \beta_{\mathsf{root}} := 2\beta + b_{\mathsf{hi}} \), and define the joint generator \( \mathsf{PRG}_{\mathsf{root}}(r, \mathsf{iv}) := \mathsf{PRG}(r, \mathsf{iv}, 0; 2\lambda) \parallel \mathsf{PRG}(r, \mathsf{iv}, 2^{31}-1; n_{\mathsf{mask}} w_{\mathsf{grind}}) \). The notation \( \mathsf{AdvPRP}^{\mathsf{PRG}_{\mathsf{root}}}[1] \) denotes the one-query advantage of this generator. Let \( \mathsf{G}^*_i \) be the hiding game with \( b^* = i \) and suppose \( \mathcal{A} \) is a \( Q \)-query hiding adversary, i.e., it makes at most \( Q \) queries to \( \mathcal{O}_{b^*} \). Then we have

\[
\begin{aligned}
\Pr[\mathsf{G}^*_0 = 1] \le{}& e^{Q\cdot(\beta_{\mathsf{root}}^2 + 4\tau\lceil \log(L)-1 \rceil \beta^2 + \tau a_{\mathsf{leaf}}^2)/2^{128}} \cdot \Big( \Pr[\mathsf{G}^*_1 = 1] \\
&\quad + Q \cdot \mathsf{AdvPRP}^{\mathsf{PRG}_{\mathsf{root}}}_{\mathcal{B}_{1.1}}[1] + Q \cdot \tau \lceil \log(L) - 1 \rceil \cdot \mathsf{AdvPRP}^{\mathsf{PRG}_{2\lambda}}_{\mathcal{B}_1}[1] \\
&\quad + Q \cdot \tau \cdot \mathsf{AdvPRP}^{\mathsf{leaf}}_{\mathcal{B}_{2,3}} \\
&\quad + 2^{-\lambda} + Q 2^{-\lambda} + K_{\max}(Q Q_5 + 2 n_{\mathsf{mult}} Q^2) 2^{-(128+\lambda)} \Big)
\end{aligned}
\]

where \( K_{\max} := \lambda \) is the preimage bound on \( \mathsf{H}_4 \) (see Corollary 10.18), and the leaf terms \( a_{\mathsf{leaf}} \) and \( \mathsf{AdvPRP}^{\mathsf{leaf}} \) are defined per variant, with \( h_{\hat{\ell}} := \lceil \hat{\ell}/128 \rceil \):

- for \( \mathsf{FAEST} \): \( a_{\mathsf{leaf}} = a_{\mathsf{CTR}} = 4\beta N_0 + h_{\hat{\ell}} \) and \( \mathsf{AdvPRP}^{\mathsf{leaf}}_{\mathcal{B}_{2,3}} = \mathsf{AdvPRP}^{\mathsf{PRG}_{4\lambda}}_{\mathcal{B}_2}[N_0] + \mathsf{AdvPRP}^{\mathsf{PRG}_{\hat{\ell}}}_{\mathcal{B}_3}[1] \);
- for \( \mathsf{FAEST\text{-}EM} \): \( a_{\mathsf{leaf}} = a_{\mathsf{EM}} = 2\beta + h_{\hat{\ell}} \) and \( \mathsf{AdvPRP}^{\mathsf{leaf}}_{\mathcal{B}_{2,3}} := \mathsf{AdvPRP}^{\mathsf{PRG}^{\mathsf{pair}}_{\mathsf{EM}}}_{\mathcal{B}_{2,3}}[1] \), where \( \mathsf{PRG}^{\mathsf{pair}}_{\mathsf{EM},i}(s, \mathsf{iv}) := \mathsf{PRG}(s, \mathsf{iv}, i+L-1; 2\lambda) \parallel \mathsf{PRG}(s, \mathsf{iv}, i+2^{31}; \hat{\ell}) \) and the advantage is the maximum over \( i \in [0..\tau) \).

Note that we can sample the challenges \( (\mathsf{chall}^j_3)_{j\in[1..Q]} \) before committing without changing the oracle’s output, because whether or not \( \mathsf{BAVC.Open} \) rejects a challenge is independent from the actual commitment. Hence, all decommitment indices for all \( \mathsf{VC} \) commitments are known at commitment time. That is, while \( \mu^j \) is adaptively chosen, we only assert selective security for the actual VOLE commitment.

*Proof.* As remarked above, we assume that \( (\mathsf{chall}^j_3)_{j\in[1,Q]} \) is sampled before the commitments are generated, so that we are obviously in a selective security setting for \( \mathsf{BAVC} \)

<sup>21</sup> Given \( \mathsf{chall}_3 \) and \( (\widehat{\mathbf{c}}_1, \ldots, \widehat{\mathbf{c}}_{\tau-1}, \widehat{\mathbf{u}}, (\widehat{\bar{\mathbf{u}}}_m)_{m\in[0..n_{\mathsf{mask}})}) \) the parameters \( L^0_e, L^1_e \) are defined via \( \mathsf{VOLEReconstruct} \) (as are \( \mathbf{Q}, \bar{\mathbf{q}}_{m\in[0..n_{\mathsf{mask}})} \)). Thus, for \( b^* = 1 \), it makes sense to (re-)program \( \mathsf{H}_5 \) as defined, which is consistent with \( \mathsf{VOLEReconstruct} \) by construction. Note also, that instead of reprogramming \( \mathsf{H}_5 \), the distinction between computing \( \mathbf{c}_{\mathsf{mult}} \) in \( b^* = 0 \) and \( b^* = 1 \) could be implemented already during \( \mathsf{VOLECommit} \). However, to avoid repeating the code of \( \mathsf{VOLECommit} \) here, we opt for the current presentation.

<!-- PDF page 92 -->

openings. Moreover, as noted in Footnote 21, we can now compute the opening information \( \mathbf{Q}^j, \bar{\mathbf{q}}_{m\in[0..n_{\mathsf{mask}})}, \mathbf{c}^j_{\mathsf{mult}} \) given only \( \mathsf{iv}^j \), \( \mathsf{chall}^j_3 \) and

\[
(\widehat{\mathbf{c}}^j_1, \ldots, \widehat{\mathbf{c}}^j_{\tau-1}, \widehat{\mathbf{c}_{\mathsf{mult}}}^j, \widehat{\mathbf{u}}^j, (\widehat{\bar{\mathbf{u}}}^j_m)_{m\in[0..n_{\mathsf{mask}})})
\]

Hence, we concentrate on the distribution of the above values.

We argue in two main steps: First, we replace the hidden outputs \( (\mathbf{u}^j, \bar{\mathbf{u}}^j_m) \) of the \( \mathsf{BAVC} \) commitments with true randomness. Then, we replace the output of \( \mathsf{ConvertToVOLE} \) and \( \mathbf{c}^j_{\mathsf{mult}} \). By analyzing the resulting distribution, we find that each \( \mathbf{u}^j_i, \bar{\mathbf{u}}^j_m \) and \( \mathbf{c}^j_i, \mathbf{c}^j_{\mathsf{mult}} \) will be uniformly random, as required.

<u>Game \( \mathsf{G}_0 \) (Real hiding experiment with \( b = 0 \)).</u> By definition, \( \mathsf{G}_0 = \mathsf{G}^*_0 \), is the hiding experiment with the challenge bit \( b^* = 0 \), i.e., the \( \mathcal{O}_0 \) is used and all oracle outputs

\[
(\widehat{\mathbf{c}}^j_1, \ldots, \widehat{\mathbf{c}}^j_{\tau-1}, \mathbf{c}^j_{\mathsf{mult}}, \widehat{\mathbf{u}}^j, (\widehat{\bar{\mathbf{u}}}^j_m)_{m\in[0..n_{\mathsf{mask}})})
\]

correspond to the generated commitment.

We describe the changes to one oracle response using games \( \mathsf{G}_0, \ldots, \mathsf{G}_5 \). In the complete experiment, we first apply the changes from \( \mathsf{G}_0 \) to \( \mathsf{G}_3 \), one response at a time, to all \( Q \) responses, while \( \mathsf{H}_5 \) is still evaluated honestly. After these computational changes have been completed, we take a statistical hop to \( \mathsf{G}_4 \), which aborts if \( \mathsf{H}_4 \) fails to satisfy the bounded preimage property, and then apply the final change from \( \mathsf{G}_4 \) to \( \mathsf{G}_5 \), again one response at a time. Each game still answers every oracle invocation immediately, so this order preserves the adaptive interface. For readability, we omit the superscript \( j \) in the reductions and variables.

<u>Game \( \mathsf{G}_1 \) (Randomize hidden GGM tree seeds and \( (\mathbf{u}^{(0)}_{\mathsf{hi}}, \ldots, \mathbf{u}^{(n_{\mathsf{mask}}-1)}_{\mathsf{hi}}) \)).</u> In game \( \mathsf{G}_1 \), we replace all hidden seeds \( k_{\alpha_i} \) in \( \mathsf{BAVC.Commit} \) (line 5) and and \( (\mathbf{u}^{(0)}_{\mathsf{hi}}, \ldots, \mathbf{u}^{(n_{\mathsf{mask}}-1)}_{\mathsf{hi}}) \) in \( \mathsf{FAEST.VOLECommit} \) (line 10) in the commitment computation with truly random seeds, and consistently use these during decommitment.

The top-level replacement jointly replaces \( \mathsf{PRG}(r, \mathsf{iv}, 0; 2\lambda) \) in the first GGM layer and \( \mathsf{PRG}(r, \mathsf{iv}, 2^{31}-1; n_{\mathsf{mask}} \cdot w_{\mathsf{grind}}) \) in \( \mathsf{FAEST.VOLECommit} \) (line 10) using \( \mathsf{PRG}_{\mathsf{root}} \). The two tweak ranges are disjoint by \( (\tau+1)2^k < 2^{31} \). For the GGM tree in layers in \( \mathsf{BAVC.Commit} \) (line 5), we use an additional hybrid argument. Namely, we make use of the proof that the GGM construction is a selectively secure puncturable PRF from a length-doubling PRG, and use the hybrids to (eventually) randomize the hidden seeds. Following that proof, we successively replace \( \mathsf{PRG} \) calls along the path from the root to the leaf \( \alpha_i = \mathsf{BAVC.PosInTree}(i, \varDelta_i) \) (for \( i \in [0, \tau) \)) by truly random outputs. After at most \( \tau\lceil \log(L)-1 \rceil \) hybrid steps (omitting the top layer), the leaf seeds \( k_{\alpha_i} \) are replaced with random values. By applying Corollary 10.10 and Remark 10.11 we arrive at

\[
\begin{aligned}
\Pr[\mathsf{G}_0 = 1] &\le e^{\beta_{\mathsf{root}}^2/2^{128}} \cdot (e^{(2\beta)^2/2^{128}})^{\tau\lceil \log(L)-1 \rceil} \\
&\qquad \cdot (\Pr[\mathsf{G}_1 = 1] + \mathsf{AdvPRP}^{\mathsf{PRG}_{\mathsf{root}}}_{\mathcal{B}_{1.1}}[1] + \sum_{i=2}^{1+\tau\lceil \log(L)-1 \rceil} \mathsf{AdvPRP}^{\mathsf{PRG}_{2\lambda}}_{\mathcal{B}_{1.i}}[1]) \\
&= e^{(\beta_{\mathsf{root}}^2 + 4\tau\lceil \log(L)-1 \rceil \beta^2)/2^{128}} \\
&\qquad \cdot (\Pr[\mathsf{G}_1 = 1] + \mathsf{AdvPRP}^{\mathsf{PRG}_{\mathsf{root}}}_{\mathcal{B}_{1.1}}[1] + \tau\lceil \log(L) - 1 \rceil \cdot \mathsf{AdvPRP}^{\mathsf{PRG}_{2\lambda}}_{\mathcal{B}_1}[1])
\end{aligned}
\]

since each call to \( \mathsf{PRG}(k_\alpha, \mathsf{iv}, \alpha; 2\lambda) \) in line 5 of \( \mathsf{BAVC.Commit} \) outputs \( 2\beta = \frac{2\lambda}{128} \) blocks for \( T = 1 \) queries and we have at most \( \tau\lceil \log(L) - 1 \rceil \) hybrid steps, and the first special step outputs a total of \( \beta_{\mathsf{root}} = 2\beta + \lceil n_{\mathsf{mask}} w_{\mathsf{grind}}/128 \rceil \) PRG blocks due to the joint root and mask-high-bits generation.

<u>Game \( \mathsf{G}_2 \) (Randomize hidden \( \mathsf{LeafCommit} \) outputs).</u> In game \( \mathsf{G}_2 \) for \( \mathsf{FAEST} \), we replace the outputs \( (\mathsf{sd}_{i,\varDelta_i}, \mathsf{com}_{i,\varDelta_i}) \) corresponding to the hidden leaves \( \alpha_0, \ldots, \alpha_{\tau-1} \) in line 8 of

<!-- PDF page 93 -->

\( \mathsf{BAVC.Commit} \) by \( (\mathsf{sd}_{i,\varDelta_i}, \mathsf{LeafHash}(\mathsf{uhash}, \mathsf{sd}_{i,\varDelta_i} \Vert s_0 \Vert s_1 \Vert s_2)) \) for random \( (\mathsf{sd}_{i,\varDelta_i}, s_0, s_1, s_2) \leftarrow \{0,1\}^{4\lambda} \). Note that \( (\mathsf{sd}, \mathbf{x}_1) \mapsto (\mathsf{sd}, \mathsf{LeafHash}(\mathsf{uhash}, (\mathsf{sd}, \mathbf{x}_1))) \) is a permutation on \( \{0,1\}^{4\lambda} \) for fixed \( \mathsf{uhash} \). Hence, the output \( (\mathsf{sd}_{i,\varDelta_i}, \mathsf{com}_{i,\varDelta_i}) \) will be uniform.

<span style="color:magenta">For \( \textcolor{magenta}{\mathsf{FAEST\text{-}EM}} \), the changes of games \( \textcolor{magenta}{\mathsf{G}_2} \) and \( \textcolor{magenta}{\mathsf{G}_3} \) are performed in one joint hybrid, since \( \textcolor{magenta}{\mathsf{com}_{i,\varDelta_i} = \mathsf{PRG}(k_{\alpha_i}, \mathsf{iv}, i+L-1; 2\lambda)} \) and \( \textcolor{magenta}{\mathbf{r}_{0,\varDelta_i} = \mathsf{PRG}(k_{\alpha_i}, \mathsf{iv}, i+2^{31}; \hat{\ell})} \) use the same seed \( \textcolor{magenta}{k_{\alpha_i}} \). The derived generator \( \textcolor{magenta}{\mathsf{PRG}^{\mathsf{pair}}_{\mathsf{EM},i}} \) defined in the lemma statement replaces both values by independent uniform strings in this joint hybrid.</span>

For \( \mathsf{FAEST} \), since in game \( \mathsf{G}_1 \), all seeds \( k_{\alpha_i} \) are truly random, we can apply pseudorandomness of \( \mathsf{LeafCommit} \) to replace the outputs \( (\mathsf{sd}_{i,\varDelta_i}, \mathsf{com}_{i,\varDelta_i}) \) corresponding to leaves \( \alpha_0, \ldots, \alpha_{\tau-1} \) in line 8 of \( \mathsf{BAVC.Commit} \) by randomness. Again, we apply Corollary 10.10 and Remark 10.11 to arrive at

\[
\begin{aligned}
\Pr[\mathsf{G}_1 = 1] &\le (e^{(4\beta)^2 N_0^2/2^{128}})^\tau (\Pr[\mathsf{G}_2 = 1] + \sum_{i=0}^{\tau-1} \mathsf{AdvPRP}^{\mathsf{PRG}_{4\lambda}}_{\mathcal{B}_{2.i}}[N_i]) \\
&\le e^{16\tau\beta^2 N_0^2/2^{128}} (\Pr[\mathsf{G}_2 = 1] + \tau \cdot \mathsf{AdvPRP}^{\mathsf{PRG}_{4\lambda}}_{\mathcal{B}_2}[N_0])
\end{aligned}
\]

since each call \( \mathsf{PRG}(k_{\alpha_i}, \mathsf{iv}, \alpha; 4\lambda) \) outputs \( 4\beta = \frac{4\lambda}{128} \) blocks for \( T = N_i \) queries, and \( N_i \le N_0 \) by definition of \( N_i \) (see Table 5.1).

<span style="color:magenta">For \( \textcolor{magenta}{\mathsf{FAEST\text{-}EM}} \), the joint change gives</span>

\[
\textcolor{magenta}{\Pr[\mathsf{G}_1 = 1] \le e^{\tau a_{\mathsf{EM}}^2/2^{128}} \left( \Pr[\mathsf{G}_3 = 1] + \tau \mathsf{AdvPRP}^{\mathsf{PRG}^{\mathsf{pair}}_{\mathsf{EM}}}_{\mathcal{B}_{2,3}}[1] \right),}
\]

<span style="color:magenta">where the advantage is the maximum over \( \textcolor{magenta}{i \in [0..\tau)} \).</span>

<u>Game \( \mathsf{G}_3 \) (Switch \( \mathsf{ConvertToVOLE} \) to random).</u> In game \( \mathsf{G}_3 \), for \( \mathsf{FAEST} \), we replace the output of \( \mathbf{r}_{0,\varDelta_i} = \mathsf{PRG}(\mathsf{sd}_{i,\varDelta_i}, \mathsf{iv}, i+2^{31}; \hat{\ell}) \) in line 2 of that \( \mathsf{ConvertToVOLE} \) computation called from \( \mathsf{VOLECommit} \) line 3 by true randomness.

In the output of \( \mathsf{ConvertToVOLE} \), \( \mathbf{u}_i \) equals \( \mathbf{u}_i = \sum_{j\in[0,N_i)} \mathsf{PRG}(\mathsf{sd}_{i,j}, \mathsf{iv}, i+2^{31}; \hat{\ell}) \) and thus if a single summand \( \mathbf{r}_{0,\varDelta_i} = \mathsf{PRG}(\mathsf{sd}_{i,\varDelta_i}, \ldots) \) is truly random, so is \( \mathbf{u}_i \). Hence, all \( \mathbf{u}_i \) in \( \mathsf{VOLECommit} \) line 3 are truly random. Consequently, the outputs \( \mathbf{u} \) and \( \mathbf{c}_i = \mathbf{u}_i \oplus \mathbf{u} \) (from lines 6 and 8) are truly random in \( \mathsf{G}_3 \). Notice also that all \( \bar{\mathbf{u}}_m \) are uniformly random: the disjoint coordinates forming \( \mathbf{u}^{(m)}_{\mathsf{low}} \) are uniform after the hidden \( \mathsf{ConvertToVOLE} \) summands have been replaced, the values \( \mathbf{u}^{(m)}_{\mathsf{hi}} \) are independent and uniform by game \( \mathsf{G}_1 \), and the CRT decomposition used in their definition is bijective.

By the change in game \( \mathsf{G}_2 \), we know that the seed \( \mathsf{sd}_{i,\varDelta_i} \) which is input into \( \mathsf{ConvertToVOLE} \) in line 3 of \( \mathsf{VOLECommit} \) is truly random, so we can reduce to PRG security as before. We get

\[
\begin{aligned}
\Pr[\mathsf{G}_2 = 1] &\le (e^{(\lceil \hat{\ell}/128 \rceil)^2/2^{128}})^\tau (\Pr[\mathsf{G}_3 = 1] + \sum_{i=0}^{\tau-1} \mathsf{AdvPRP}^{\mathsf{PRG}_{\hat{\ell}}}_{\mathcal{B}_{3.i}}[1]) \\
&\le e^{\tau(\lceil \hat{\ell}/128 \rceil)^2/2^{128}} (\Pr[\mathsf{G}_3 = 1] + \tau \cdot \mathsf{AdvPRP}^{\mathsf{PRG}_{\hat{\ell}}}_{\mathcal{B}_3}[1])
\end{aligned}
\]

since we have \( \lceil \hat{\ell}/128 \rceil \) blocks of output in \( \mathsf{PRG}(\mathsf{sd}_i, \mathsf{iv}, i; \hat{\ell}) \) in for the \( i \)-th run of \( \mathsf{ConvertToVOLE} \) (for \( i \in [0, \tau-1] \)), where each only has \( T = 1 \) queries.

<u>Game \( \mathsf{G}_4 \) (Abort if \( \mathsf{H}_4 \) not preimage bounded).</u> If \( \mathsf{H}_4 \) is not \( K_{\max} \)-preimage bounded (Definition 10.15), the experiment outputs 0. By Corollary 10.18,

\[
\Pr[\mathsf{G}_3 = 1] \le \Pr[\mathsf{G}_4 = 1] + 2^{-\lambda}.
\]

Since this and the following hops are statistical, it’s not a problem that this event is inefficiently decidable as no reduction needs to test it.

<u>Game \( \mathsf{G}_5 \) (Switch \( \mathbf{c}_{\mathsf{mult}} \) to random).</u> In game \( \mathsf{G}_5 \), we sample \( \mathbf{c}_{\mathsf{mult}} \leftarrow \mathbb{F}_2^{n_{\mathsf{mask}} \times n_{\mathsf{mult}}} \) uniformly random in \( \mathsf{VOLECommit} \) (line 26), set \( \mathbf{c}_{\mathsf{mult}}[\cdot, e] := 0^{n_{\mathsf{mask}}} \) for \( e \in [n_{\mathsf{mult}}..\bar{n}_{\mathsf{mult}}) \), and

<!-- PDF page 94 -->

program \( \mathsf{H}_5 \) consistently. If \( \mathsf{H}_5 \) is already defined on a query the game wants to program, the experiment outputs 0 (i.e., the adversary loses). Note that, since \( \mathsf{chall}_3 \) is known from the start, we can derive \( L'_e \) (\( \mathsf{VOLEReconstruct} \), line 24) and program \( \mathsf{H}_5 \) as claimed.<sup>22</sup>

Next, we bound the change in advantage by these modifications. In \( \mathsf{VOLECommit} \), we have

\[
\begin{aligned}
(\mathbf{a}_0, \cdots, \mathbf{a}_{\lambda-w_{\mathsf{grind}}-1}) &= [\mathbf{V}_0 \cdots \mathbf{V}_{\tau-1}]\vert_{[0..\lambda)} \in (\mathbb{F}_2^\lambda)^{\lambda-w_{\mathsf{grind}}} \\
\mathbf{c}_{\mathsf{mult}}[m, e] &= \mathsf{H}_5(\mathsf{iv}, e, L^0_e)[m] \oplus \mathsf{H}_5(\mathsf{iv}, e, L^1_e)[m] \oplus f_e(\bar{\mathbf{u}}_m) \in \mathbb{F}_2 \\
L^0_e &:= \bigoplus_{j\,:\,\mathbf{G}[e][j]=1} \mathbf{a}_j \in \mathbb{F}_2^\lambda \\
L^1_e &:= L^0_e \oplus \mathbf{u}[0..\lambda)
\end{aligned}
\]

and in \( \mathsf{VOLEReconstruct} \), we have

\[
\begin{aligned}
(\mathbf{a}'_0, \cdots, \mathbf{a}'_{\lambda-w_{\mathsf{grind}}-1}) &= [\mathbf{Q}_0 \cdots \mathbf{Q}_{\tau-1}]\vert_{[0..\lambda)} \in (\mathbb{F}_2^\lambda)^{\lambda-w_{\mathsf{grind}}} \\
\gamma_e &= \mathbf{G}[e] \cdot \varDelta' \in \mathbb{F}_2 \\
L'_e &= \bigoplus_{j\,:\,\mathbf{G}[e][j]=1} \mathbf{a}'_j \in \mathbb{F}_2^\lambda \\
\tilde{q}_{m,e} &= \mathbf{h}_e[m] \oplus \gamma_e \cdot \mathbf{c}_{\mathsf{mult}}[m, e] \in \mathbb{F}_2
\end{aligned}
\]

where \( L'_e = L_e^{\gamma_e} \) holds by construction. Note that, by definition, \( L_e^{\gamma_e \oplus 1} = L'_e \oplus \mathbf{u}[0..\lambda) \). In game \( \mathsf{G}_4 \), the vector \( (\mathbf{u}, \mathbf{c}_1, \ldots, \mathbf{c}_{\tau-1}) \) is jointly uniform, while the reconstruction from the opened seeds is independent of the hidden random summands. Since \( L'_e \) depends only on that reconstruction, the challenge, and the correction vectors, it is independent of \( \mathbf{u} \) even conditioned on the preceding transcript, so \( L_e^{\gamma_e \oplus 1} \) is uniformly distributed conditioned on the preceding transcript. Hence, we can program

\[
\mathsf{H}_5(\mathsf{iv}, e, L_e^{\gamma_e \oplus 1}) := \mathbf{c}_{\mathsf{mult}}[\cdot, e] \oplus \mathsf{H}_5(\mathsf{iv}, e, L_e^{\gamma_e}) \oplus (f_e(\bar{\mathbf{u}}_m))_{m\in[0..n_{\mathsf{mask}})} \in \mathbb{F}_2^{n_{\mathsf{mask}}} \tag{9}
\]

dependent on \( \mathbf{c}_{\mathsf{mult}}[m, e] \), unless the event that \( (\mathsf{iv}, e, L_e^{\gamma_e \oplus 1}) \) was already programmed occurs. We bound this probability below. Observe that, conditioned on \( \mathsf{H}_4 \) being \( K_{\max} \)-preimage bounded and on the complete transcript and all game randomness fixed before the fresh randomness for the \( j \)-th oracle response is sampled, for every \( v \in \{0,1\}^{128} \),

\[
\Pr[\mathsf{iv}^j = v] \le K_{\max} 2^{-128}.
\]

Moreover, even after fixing \( \mathsf{iv}^j = v \), the value \( L_e^{\gamma^j_e \oplus 1} \) is uniformly distributed in \( \mathbb{F}_2^\lambda \), so, for every \( e \in [0..n_{\mathsf{mult}}) \), \( v \in \{0,1\}^{128} \), and \( z \in \mathbb{F}_2^\lambda \),

\[
\Pr\left[ (\mathsf{iv}^j, e, L_e^{\gamma^j_e \oplus 1}) = (v, e, z) \right] \le K_{\max} 2^{-(128+\lambda)},
\]

where both probabilities are conditioned on the transcript and previously fixed randomness described above. A programming failure for \( (\mathsf{iv}, e, L_e^{\gamma_e \oplus 1}) \) happens only if:

- \( L^0_e = L^1_e \), i.e., if \( \mathbf{u}[0..\lambda) = 0^\lambda \); or
- \( \mathcal{A} \) queried some \( (\mathsf{iv}, e, L_e^{\gamma_e \oplus 1}) \) previously; or
- A previous internal query or programming in oracle \( \mathcal{O}_{b^*} \) defined it.

<sup>22</sup> As mentioned in Footnote 21, we can (and do) modify the computation of \( \mathbf{c}_{\mathsf{mult}} \) in \( \mathsf{VOLECommit} \) directly and program \( \mathsf{H}_5 \) directly, instead of computing \( \mathsf{VOLECommit} \) honestly and then resampling \( \mathbf{c}_{\mathsf{mult}} \) and reprogramming \( \mathsf{H}_5 \) (as described in the oracle).

<!-- PDF page 95 -->

Notice that \( e \in [0..n_{\mathsf{mult}}) \) effectively act as domain separators for \( \mathsf{H}_5 \) queries. In particular, the \( Q_5 \) queries of \( \mathcal{A} \) are separated by \( e \). Let \( Q^{<j}_{5,e} \) be the number of prior adversarial queries with gate index \( e \), so \( \sum_e Q^{<j}_{5,e} \le Q_5 \). For the \( j \)-th oracle query and fixed \( e \), there are at most \( Q^{<j}_{5,e} + 2(j-1) \) previously queried or programmed points in \( \mathsf{H}_5 \). Using the min-entropy, a union bound, and accounting for domain-separating by \( e \) in \( \mathcal{A} \)’s queries, the programming failure is at most

\[
2^{-\lambda} + K_{\max}(Q_5 + 2 n_{\mathsf{mult}}(j-1)) \cdot 2^{-(128+\lambda)}.
\]

In that case, \( \mathsf{G}_5 \) also sets \( \mathsf{fail} = 1 \) in the oracle call. Since games \( \mathsf{G}_4 \) and \( \mathsf{G}_5 \) are identically distributed unless a programming failure happens, we find

\[
\Pr[\mathsf{G}_4 = 1] \le \Pr[\mathsf{G}_5 = 1] + 2^{-\lambda} + K_{\max}(Q_5 + 2 n_{\mathsf{mult}}(j-1)) 2^{-(128+\lambda)} \tag{10}
\]

<u>Completing the proof.</u> Finally, note that since the outputs \( \mathbf{c}_i \), \( \mathbf{u} \), \( \bar{\mathbf{u}}_m \) and \( \mathbf{c}_{\mathsf{mult}} \) are now uniformly random, the only difference between the ideal \( \mathsf{G}^*_1 \) and the last game is the preimage-boundedness abort condition. It therefore holds that \( \Pr[\mathsf{G}_5 = 1] \le \Pr[\mathsf{G}^*_1 = 1] \).

Putting everything together, we get

\[
\begin{aligned}
\Pr[\mathsf{G}^*_0 = 1] \le{}& (e^{(\beta_{\mathsf{root}}^2 + 4\tau\lceil \log(L)-1 \rceil \beta^2 + \tau a_{\mathsf{leaf}}^2)/2^{128}})^Q \cdot \Big( \Pr[\mathsf{G}^*_1 = 1] \\
&\quad + Q \cdot \mathsf{AdvPRP}^{\mathsf{PRG}_{\mathsf{root}}}_{\mathcal{B}_{1.1}}[1] + Q \cdot \tau \lceil \log(L) - 1 \rceil \cdot \mathsf{AdvPRP}^{\mathsf{PRG}_{2\lambda}}_{\mathcal{B}_1}[1] \\
&\quad + Q \cdot \tau \cdot \mathsf{AdvPRP}^{\mathsf{leaf}}_{\mathcal{B}_{2,3}} \\
&\quad + 2^{-\lambda} + Q \cdot \Big( 2^{-\lambda} + K_{\max}(Q_5 + 2 n_{\mathsf{mult}} Q) 2^{-(128+\lambda)} \Big) \Big)
\end{aligned}
\]

where the first \( 2^{-\lambda} \) term is the cost of the \( \mathsf{G}_4 \) abort, while the remaining programming terms follow from summing over the \( Q \) applications of \( \mathsf{G}_5 \) over all queries.

For \( \mathsf{FAEST} \), we collected the leaf terms of games \( \mathsf{G}_2 \) and \( \mathsf{G}_3 \) using \( 16\beta^2 N_0^2 + h_{\hat{\ell}}^2 \le (4\beta N_0 + h_{\hat{\ell}})^2 = a_{\mathsf{leaf}}^2 \) and \( \mathsf{AdvPRP}^{\mathsf{PRG}_{4\lambda}}_{\mathcal{B}_2}[N_0] + \mathsf{AdvPRP}^{\mathsf{PRG}_{\hat{\ell}}}_{\mathcal{B}_3}[1] = \mathsf{AdvPRP}^{\mathsf{leaf}}_{\mathcal{B}_{2,3}} \). <span style="color:magenta">For \( \textcolor{magenta}{\mathsf{FAEST\text{-}EM}} \), the joint hybrid replacing games \( \textcolor{magenta}{\mathsf{G}_2} \) and \( \textcolor{magenta}{\mathsf{G}_3} \) contributes exactly \( \textcolor{magenta}{\tau a_{\mathsf{EM}}^2 = \tau a_{\mathsf{leaf}}^2} \) to the exponent and \( \textcolor{magenta}{\tau \mathsf{AdvPRP}^{\mathsf{PRG}^{\mathsf{pair}}_{\mathsf{EM}}}_{\mathcal{B}_{2,3}}[1] = \tau \mathsf{AdvPRP}^{\mathsf{leaf}}_{\mathcal{B}_{2,3}}} \) per oracle query, so the displayed bound holds verbatim.</span> This concludes the proof. \( \square \)

#### 10.5.3 Unpredictability

We define unpredictability in a slightly non-standard manner, namely we let the adversary \( \mathcal{A} \) output a bit and replace that bit with 0 if it succeeded in guessing. This is tailored to our application of unpredictability, where \( \mathcal{A} \) will actually be a (hybrid) game which outputs 1 if the EUF-CMA adversary succeeds. Hence, replacing the output 1 with 0 means that the EUF-CMA adversary loses the modified EUF-CMA game if it predicts a commitment.

**Lemma 10.25 (\( \mathsf{VOLECommit} \) is unpredictable).** Fix \( \mathtt{param} \), \( \mathtt{param}_{\mathsf{VOLE}} \) and let \( \hat{\ell} := \ell + n_{\mathsf{mask}} d_0 \). Let \( \mathcal{A} \) be an adversary in the following game \( \mathsf{ExpUnpred}^{\mathsf{VOLECommit},\hat{\ell},\mathtt{param},\mathtt{param}_{\mathsf{VOLE}}}_{b,\mathcal{A}}(\lambda) \):

1. \( (\mathcal{L}_{\mathsf{com}}, \mu, \mathsf{state}) \leftarrow \mathcal{A}^{\mathsf{H}_0,\mathsf{H}_1,\mathsf{H}_4,\mathsf{H}_5}(1^\lambda) \), where \( \mu \in \{0,1\}^{2\lambda} \) is an IV label.
2. \( r \leftarrow \{0,1\}^\lambda \), \( \mathsf{iv}^{\mathsf{pre}} \leftarrow \{0,1\}^{128} \)
3. \( \mathsf{iv} \leftarrow \mathsf{H}_4(\mathsf{iv}^{\mathsf{pre}} \Vert \mu) \)
4. \( C = (\mathsf{com}, \mathsf{decom}, \mathbf{c}_1, \ldots, \mathbf{c}_{\tau-1}, \mathbf{c}_{\mathsf{mult}}, \mathbf{u}, \mathbf{V}, (\bar{\mathbf{u}}_m, \bar{\mathbf{v}}_m)_{m\in[0..n_{\mathsf{mask}})}) := \mathsf{VOLECommit}(r, \mathsf{iv}, \hat{\ell}; \mathtt{param}, \mathtt{param}_{\mathsf{VOLE}}) \)
5. Let \( C_{\mathsf{pub}} := (\mathsf{com}, \mathbf{c}_1, \ldots, \mathbf{c}_{\tau-1}, \mathbf{c}_{\mathsf{mult}}, \mathsf{iv}^{\mathsf{pre}}) \).
6. Let \( b' \leftarrow \mathcal{A}^{\mathsf{H}_0,\mathsf{H}_1,\mathsf{H}_4,\mathsf{H}_5}(\mathsf{state}, C, \mathsf{iv}^{\mathsf{pre}}) \).

<!-- PDF page 96 -->

7. If \( C_{\mathsf{pub}} \in \mathcal{L}_{\mathsf{com}} \) and \( b = 1 \) output \( 0 \). Else output \( b' \).

For brevity, let \( \mathsf{G}^{\mathsf{unpred}}_b \) denote the output of \( \mathsf{ExpUnpred}^{\mathsf{VOLECommit},\hat{\ell},\mathtt{param},\mathtt{param}_{\mathsf{VOLE}}}_{b,\mathcal{A}} \) for \( b \in \{0,1\} \). Also let \( \beta = \frac{\lambda}{128} \). For any adversary \( \mathcal{A} \) which makes at most \( Q_1 \) queries to \( \mathsf{H}_1 \), and outputs lists \( \mathcal{L}_{\mathsf{com}} \) of size at most \( Q_{\mathsf{com}} \), whose entries have the same shape as \( C_{\mathsf{pub}} \), we have

\[
\begin{aligned}
\Pr[\mathsf{G}^{\mathsf{unpred}}_0 = 1] \le{}& \Pr[\mathsf{G}^{\mathsf{unpred}}_1 = 1] + e^{(\beta_{\mathsf{root}}^2 + 4\lceil \log(L)-1 \rceil \beta^2 + a_{\mathsf{leaf}}^2)/2^{128}} \cdot \Big( \\
&\quad \mathsf{AdvPRP}^{\mathsf{PRG}_{\mathsf{root}}}_{\mathcal{B}_{1.1}}[1] + \lceil \log(L) - 1 \rceil \cdot \mathsf{AdvPRP}^{\mathsf{PRG}_{2\lambda}}_{\mathcal{B}_1}[1] + \mathsf{AdvPRP}^{\mathsf{leaf}}_{\mathcal{B}_{2,3}} \\
&\quad + (2 Q_1 + Q_{\mathsf{com}}) \cdot 2^{-2\lambda} \Big)
\end{aligned}
\]

where \( \mathsf{PRG}_{\mathsf{root}} \), \( \beta_{\mathsf{root}} \), \( \mathsf{AdvPRP}^{\mathsf{leaf}} \) and \( a_{\mathsf{leaf}} \) are the variant-dependent quantities defined in Lemma 10.24.

We note that, intuitively, unpredictability follows immediately from hiding (by replacing the outputs \( \mathbf{c}_i \) with true randomness). However, we claim a concretely better bound on the adversary success, which we argue below.

*Proof.* The proof is a single-query (\( Q = 1 \)) version of the first two hops of Lemma 10.24, applied to a truncated game which only computes the \( \mathsf{BAVC} \) commitment.

*Step 1 (Reduce to guessing \( \mathsf{com} \)).* The games \( \mathsf{G}^{\mathsf{unpred}}_0 \) and \( \mathsf{G}^{\mathsf{unpred}}_1 \) are identically distributed unless \( C_{\mathsf{pub}} \in \mathcal{L}_{\mathsf{com}} \), and this event is determined by Lines 1–5, which are identical in both games. Moreover, it implies the event \( \mathsf{Fail}_{\mathsf{com}} \) that some entry of \( \mathcal{L}_{\mathsf{com}} \) has \( \mathsf{com} \) as its first component. Hence

\[
\Pr[\mathsf{G}^{\mathsf{unpred}}_0 = 1] \le \Pr[\mathsf{G}^{\mathsf{unpred}}_1 = 1] + \Pr[\mathsf{Fail}_{\mathsf{com}}],
\]

and it remains to show that \( \mathsf{com} \) is hard to guess ahead of time.

*Step 2 (A truncated guessing game).* Let \( \mathsf{G}'_0 \) denote the game that runs the first stage of \( \mathcal{A} \), samples \( r \) and \( \mathsf{iv}^{\mathsf{pre}} \) as in Line 2, sets \( \mathsf{iv} := \mathsf{H}_4(\mathsf{iv}^{\mathsf{pre}} \Vert \mu) \), computes \( \mathsf{com} \) by running \( \mathsf{BAVC.Commit}(r, \mathsf{iv}; \mathtt{param}, \mathtt{param}_{\mathsf{VOLE}}) \), and outputs 1 if and only if \( \mathsf{Fail}_{\mathsf{com}} \) occurs; clearly \( \Pr[\mathsf{Fail}_{\mathsf{com}}] = \Pr[\mathsf{G}'_0 = 1] \). Two properties of \( \mathsf{G}'_0 \) are used below. First, \( \mathsf{G}'_0 \) never runs the second stage of \( \mathcal{A} \), so the decommitment \( \mathsf{decom} \), which contains all GGM seeds including the root \( r \), is never revealed. Second, the output of \( \mathsf{G}'_0 \) depends on \( \mathsf{com} \) only, so \( \mathsf{ConvertToVOLE} \), the values \( (\mathbf{u}^{(0)}_{\mathsf{hi}}, \ldots, \mathbf{u}^{(n_{\mathsf{mask}}-1)}_{\mathsf{hi}}) \), the correction values \( \mathbf{c}_1, \ldots, \mathbf{c}_{\tau-1} \) and \( \mathbf{c}_{\mathsf{mult}} \) (and hence all evaluations of \( \mathsf{H}_5 \)) are not needed to compute it.

*Step 3 (Randomize a single leaf commitment).* Let \( \alpha := \mathsf{BAVC.PosInTree}(0, 0) \) and let \( \mathsf{G}'_1 \) be obtained from \( \mathsf{G}'_0 \) by successively replacing the \( \lceil \log(L) \rceil \) calls \( \mathsf{PRG}(k_{\alpha'}, \mathsf{iv}, \alpha'; 2\lambda) \) in line 5 of \( \mathsf{BAVC.Commit} \) along the path from the root to \( \alpha \) by truly random values, exactly as in game \( \mathsf{G}_1 \) of Lemma 10.24. Unlike there, the root call \( \mathsf{PRG}(r, \mathsf{iv}, 0; 2\lambda) \) is replaced on its own rather than jointly with \( \mathsf{PRG}(r, \mathsf{iv}, 2^{31}-1; n_{\mathsf{mask}} w_{\mathsf{grind}}) \), since the latter is not computed in \( \mathsf{G}'_0 \) by Step 2. In \( \mathsf{G}'_1 \), the seed \( k_\alpha \) is truly random, so we may let \( \mathsf{G}'_2 \) be obtained from \( \mathsf{G}'_1 \) by replacing the output of the \( \mathsf{LeafCommit} \) call at \( \alpha \) by a truly random value, as in game \( \mathsf{G}_2 \) of Lemma 10.24. Again unlike there, only the leaf commitment \( \mathsf{com}_{0,0} \) is needed, while the leaf seed \( \mathsf{sd}_{0,0} \) and the \( \mathsf{ConvertToVOLE} \) expansion \( \mathbf{r}_{0,0} \) are not, so for \( \mathsf{FAEST\text{-}EM} \) no joint generator is required either and the replaced call is \( \mathsf{PRG}(k_\alpha, \mathsf{iv}, L-1; 2\lambda) \).

Each of these reductions simulates \( \mathsf{G}'_0 \) from its challenge value, which is possible because \( \mathsf{decom} \) is never revealed and \( \mathsf{com} \) is the only value the output depends on. Every replaced PRG call uses \( T = 1 \) query and outputs \( 2\beta \) blocks, except the leaf call, which outputs \( 4\beta \) blocks for \( \mathsf{FAEST} \) and \( 2\beta \) blocks for \( \mathsf{FAEST\text{-}EM} \). As in the proof of Lemma 10.24, every replaced seed is fresh and independent of the preceding transcript, and each replacement is made with respect to the concrete IV \( \mathsf{iv} = \mathsf{H}_4(\mathsf{iv}^{\mathsf{pre}} \Vert \mu) \). For \( \mathsf{FAEST} \), the argument of

<!-- PDF page 97 -->

game \(\mathsf{G}_2\) of Lemma 10.24 shows that \(\mathsf{com}_{0,0}\) is uniform for *every* value of \(\mathsf{uhash} = \mathsf{H}_0(\mathsf{iv})\), since \((\mathsf{sd}, \mathbf{x}_1) \mapsto (\mathsf{sd}, \mathsf{LeafHash}(\mathsf{uhash}, (\mathsf{sd}, \mathbf{x}_1)))\) is a permutation; together with Step 2 this is why no bound on the number of queries to \(\mathsf{H}_0\), \(\mathsf{H}_4\) or \(\mathsf{H}_5\) enters the lemma. We express the resulting bound in the quantities of Lemma 10.24. A distinguisher for one component of a joint generator extends to the joint generator by truncating its output, so the root step (\(\mathsf{PRG}(\cdot, \cdot, 0; 2\lambda)\)) has advantage at most \(\mathsf{AdvPRP}^{\mathsf{PRG}_{\mathsf{root}}}_{\mathcal{B}_{1.1}}[1]\), and likewise the FAEST-EM leaf step (\(\mathsf{PRG}(\cdot, \cdot, L - 1; 2\lambda)\), a component of \(\mathsf{PRG}^{\mathsf{pair}}_{\mathsf{EM},0}\)) at most \(\mathsf{AdvPRP}^{\mathsf{leaf}}_{\mathcal{B}_{2,3}}\); the FAEST leaf step has advantage \(\mathsf{AdvPRP}^{\mathsf{PRG}_{4\lambda}}_{\mathcal{B}_2}[1] \le \mathsf{AdvPRP}^{\mathsf{PRG}_{4\lambda}}_{\mathcal{B}_2}[N_0] \le \mathsf{AdvPRP}^{\mathsf{leaf}}_{\mathcal{B}_{2,3}}\) by query monotonicity; the remaining \(\lceil \log(L) \rceil - 1 = \lceil \log(L) - 1 \rceil\) inner steps have advantage \(\mathsf{AdvPRP}^{\mathsf{PRG}_{2\lambda}}_{\mathcal{B}_1}[1]\) each. For the exponent, the block counts above are bounded by \(2\beta \le \beta_{\mathsf{root}}\) for the root step and, per variant, \(4\beta \le a_{\mathsf{leaf}}\) (FAEST) resp. \(2\beta \le a_{\mathsf{leaf}}\) (FAEST-EM) for the leaf step. By Corollary 10.10 and Remark 10.11 we arrive at

\[
\begin{aligned}
\Pr[\mathsf{G}'_0 = 1] \le {} & e^{(\beta^2_{\mathsf{root}} + 4\lceil \log(L) - 1 \rceil \beta^2 + a^2_{\mathsf{leaf}})/2^{128}} \cdot \Big( \Pr[\mathsf{G}'_2 = 1] \\
& + \mathsf{AdvPRP}^{\mathsf{PRG}_{\mathsf{root}}}_{\mathcal{B}_{1.1}}[1] + \lceil \log(L) - 1 \rceil \cdot \mathsf{AdvPRP}^{\mathsf{PRG}_{2\lambda}}_{\mathcal{B}_1}[1] + \mathsf{AdvPRP}^{\mathsf{leaf}}_{\mathcal{B}_{2,3}} \Big)
\end{aligned}
\tag{11}
\]

*Step 4 (\(\mathsf{com}\) is unpredictable in \(\mathsf{G}'_2\)).* In \(\mathsf{G}'_2\), the leaf commitment \(\mathsf{com}_{0,0} \in \{0,1\}^{n_{\mathsf{leafcom}}\lambda}\) is truly random. Let \(X_0 := \mathsf{com}_{0,0} \Vert \cdots \Vert \mathsf{com}_{0,N_0-1}\), then \(h_0\) is uniformly random, unless \(\mathsf{H}_1\) was queried before on \(X_0\), which happens with probability at most \(Q_1/2^{n_{\mathsf{leafcom}}\lambda} \le Q_1/2^{2\lambda}\), since \(n_{\mathsf{leafcom}} \ge 2\) (only the first stage of \(\mathcal{A}\) runs in \(\mathsf{G}'_2\), so at most \(Q_1\) queries to \(\mathsf{H}_1\) precede this one). In addition, let \(Y := h_0 \Vert \cdots \Vert h_{\tau-1}\), then \(\mathsf{com}\) in \(\mathsf{BAVC}.\mathsf{Commit}\) is uniformly random, unless \(\mathsf{H}_1\) was queried before on \(Y\), which happens with probability at most \(Q_1/2^{2\lambda}\). Finally, note that since \(\mathsf{com}\) is uniformly random in \(\{0,1\}^{2\lambda}\) and \(\mathcal{L}_{\mathsf{com}}\) was output before \(r\) and \(\mathsf{iv}^{\mathsf{pre}}\) were sampled, also the probability of \(\mathsf{Fail}_{\mathsf{com}}\) is at most \(Q_{\mathsf{com}}/2^{2\lambda}\). Hence

\[
\Pr[\mathsf{G}'_2 = 1] \le Q_1 \cdot 2^{-n_{\mathsf{leafcom}}\lambda} + (Q_1 + Q_{\mathsf{com}}) \cdot 2^{-2\lambda} \le (2Q_1 + Q_{\mathsf{com}}) \cdot 2^{-2\lambda}
\]

Plugging this into Equation (11), and the result into the inequality of Step 1, yields the claim. \(\square\)

### 10.6 Properties of KOS Consistency Check

Here, we analyze the \(\mathsf{VOLEHash}\) check, which is essentially a \(4\lambda\)-bit output variant of the KOS OT extension [KOS15] consistency check.

**Lemma 10.26.** Let \(\mathcal{H} \subseteq \mathbb{F}^{k \times \ell}\) be an \(\epsilon\)-almost universal hash family, and let \(S \subseteq \mathbb{F} \times \mathbb{F}^\ell\) be a set (describing possible \((\varDelta, \mathbf{q})\) openings). Then there exists a map \(\mathcal{E}_{KOS,S} \colon \mathbb{F}^{k \times \ell} \times \mathbb{F}^k \times \mathbb{F}^k \to \mathbb{F}^\ell \times \mathbb{F}^\ell\) such that

\[
\Pr_{\mathbf{H} \leftarrow \mathcal{H}} \left[ \begin{aligned} \exists \widetilde{\mathbf{u}}, \widetilde{\mathbf{v}} \in \mathbb{F}^k, (\varDelta, \mathbf{q}) \in S. \, \mathbf{H}\mathbf{q} = \widetilde{\mathbf{u}} \cdot \varDelta + \widetilde{\mathbf{v}} \, \wedge \\ \mathbf{q} \neq \mathbf{u} \cdot \varDelta + \mathbf{v} \end{aligned} \right] \le \frac{\epsilon \left\lvert S \right\rvert^3}{6},
\]

where \((\mathbf{u}, \mathbf{v}) := \mathcal{E}_{KOS,S}(\mathbf{H}, \widetilde{\mathbf{u}}, \widetilde{\mathbf{v}})\).

As the security game is a bit unintuitive, let us quickly clarify it. In the game, the attacker first chooses the set \(S\), whereupon \(\mathbf{H}\) is chosen uniformly at random. An adversary can then only win if it produces \(\widetilde{\mathbf{u}}, \widetilde{\mathbf{v}}\) which fool the extractor, i.e. lead it to reconstruct \(\mathbf{u}, \mathbf{v}\) from \(S\) which are inconsistent with at least one line in \(S\). Note that the existential quantifier implies that this holds against any, potentially computationally unbounded, attacker.

<!-- PDF page 98 -->

*Proof.* We present two bad events, then describe an extractor that always works whenever these bad events do not occur.

- Bad event 1: there exists distinct \((\varDelta, \mathbf{q}_0), (\varDelta, \mathbf{q}_1) \in S\) such that \(\mathbf{H}\mathbf{q}_0 = \mathbf{H}\mathbf{q}_1\).
- Bad event 2: there exists 3 non-colinear points \((\varDelta_0, \mathbf{q}_0), (\varDelta_1, \mathbf{q}_1), (\varDelta_2, \mathbf{q}_2) \in S\) with distinct \(\varDelta_i\) such that \((\varDelta_0, \mathbf{H}\mathbf{q}_0)\), \((\varDelta_1, \mathbf{H}\mathbf{q}_1)\), and \((\varDelta_2, \mathbf{H}\mathbf{q}_2)\) are colinear in \(\mathbb{F}^{1+k}\).

We bound bad event 1 by noticing that there are at most \(\binom{\lvert S \rvert}{2}\) pairs, and for each pair the probability that \(\mathbf{H}(\mathbf{q}_1 - \mathbf{q}_0) = 0\) is at most \(\epsilon\) since \(\mathbf{H}\) is sampled from a universal hash family. By the union bound, bad event 1 has probability at most \(\epsilon\binom{\lvert S \rvert}{2}\). For bad event 2, we union bound over the at most \(\binom{\lvert S \rvert}{3}\) non-colinear triplets, and show that each is bad only with probability \(\epsilon\). The 3 points being collinear in \(\mathbb{F}^{1+k}\) is equivalent to \((\varDelta_1 - \varDelta_0, \mathbf{H}\mathbf{q}_1 - \mathbf{H}\mathbf{q}_0)\) and \((\varDelta_2 - \varDelta_0, \mathbf{H}\mathbf{q}_2 - \mathbf{H}\mathbf{q}_0)\) being linearly dependent, and since the \(\varDelta_i\) are distinct this is equivalent to

\[
\begin{aligned}
(\varDelta_1 - \varDelta_0)(\mathbf{H}\mathbf{q}_2 - \mathbf{H}\mathbf{q}_0) &= (\varDelta_2 - \varDelta_0)(\mathbf{H}\mathbf{q}_1 - \mathbf{H}\mathbf{q}_0) \\
\mathbf{H}\big((\varDelta_1 - \varDelta_0)(\mathbf{q}_2 - \mathbf{q}_0) - (\varDelta_2 - \varDelta_0)(\mathbf{q}_1 - \mathbf{q}_0)\big) &= 0.
\end{aligned}
\]

We have \((\varDelta_1 - \varDelta_0)(\mathbf{q}_2 - \mathbf{q}_0) \neq (\varDelta_2 - \varDelta_0)(\mathbf{q}_1 - \mathbf{q}_0)\) since the three points are not colinear in \(\mathbb{F}^{1+\ell}\), so the event can only occur with probability \(\epsilon\) by the universal hash property of \(\mathbf{H}\). Therefore, bad event 2 has probability at most \(\epsilon\binom{\lvert S \rvert}{3}\), and the total bad event probability is at most

\[
\epsilon\binom{\lvert S \rvert}{3} + \epsilon\binom{\lvert S \rvert}{2} = \frac{\epsilon}{6}\big(\lvert S \rvert(\lvert S \rvert - 1)(\lvert S \rvert - 2) + 3\lvert S \rvert(\lvert S \rvert - 1)\big) = \frac{\epsilon}{6}\lvert S \rvert(\lvert S \rvert - 1)(\lvert S \rvert + 1) \le \frac{\epsilon \lvert S \rvert^3}{6}.
\]

We now design the map \(\mathcal{E}_{\mathrm{KOS},S}(\mathbf{H}, \widetilde{\mathbf{u}}, \widetilde{\mathbf{v}})\) so that it outputs a line in \(\mathbb{F}^{1+\ell}\) that goes through at least the set of openings

\[
S_{\mathbf{H},\widetilde{\mathbf{u}},\widetilde{\mathbf{v}}} = \{(\varDelta, \mathbf{q}) \in S \mid \mathbf{H}\mathbf{q} = \widetilde{\mathbf{u}} \cdot \varDelta + \widetilde{\mathbf{v}}\}
\]

that would pass the KOS check. First, we can trivially handle any inputs where \(\lvert S_{\mathbf{H},\widetilde{\mathbf{u}},\widetilde{\mathbf{v}}} \rvert = 1\) by picking \(\mathbf{u} = 0\) and setting \(\mathbf{v} = \mathbf{q}\) for the one \(\mathbf{q}\); clearly this goes through at least the one point in \(S_{\mathbf{H},\widetilde{\mathbf{u}},\widetilde{\mathbf{v}}}\).

Next, assume that \(\lvert S_{\mathbf{H},\widetilde{\mathbf{u}},\widetilde{\mathbf{v}}} \rvert \ge 2\). We can also assume that all \(\varDelta\) in \(S_{\mathbf{H},\widetilde{\mathbf{u}},\widetilde{\mathbf{v}}}\) are distinct, as otherwise bad event 1 would occur. Consider any two distinct points \((\varDelta_0, \mathbf{q}_0), (\varDelta_1, \mathbf{q}_1) \in S_{\mathbf{H},\widetilde{\mathbf{u}},\widetilde{\mathbf{v}}}\), and interpolate the line through them to get

\[
\mathbf{u} = \frac{(\mathbf{q}_1 - \mathbf{q}_0)}{\varDelta_1 - \varDelta_0} \qquad \mathbf{v} = \frac{\mathbf{q}_0 \varDelta_1 - \varDelta_0 \mathbf{q}_1}{\varDelta_1 - \varDelta_0}.
\]

If for all pair of points from \(S_{\mathbf{H},\widetilde{\mathbf{u}},\widetilde{\mathbf{v}}}\) we get the same line \((\mathbf{u}, \mathbf{v})\), then clearly we can set \(\mathcal{E}_{\mathrm{KOS},S}(\mathbf{H}, \widetilde{\mathbf{u}}, \widetilde{\mathbf{v}}) = (\mathbf{u}, \mathbf{v})\), as this line will contain all the points in \(S_{\mathbf{H},\widetilde{\mathbf{u}},\widetilde{\mathbf{v}}}\). Otherwise, there would exist \(\widetilde{\mathbf{u}}, \widetilde{\mathbf{v}}\) and 3 points \((\varDelta_0, \mathbf{q}_0), (\varDelta_1, \mathbf{q}_1), (\varDelta_2, \mathbf{q}_2) \in S_{\mathbf{H},\widetilde{\mathbf{u}},\widetilde{\mathbf{v}}}\) that are not colinear in \(\mathbb{F}^{1+\ell}\). As \(S_{\mathbf{H},\widetilde{\mathbf{u}},\widetilde{\mathbf{v}}}\) is defined by a line in \(\mathbb{F}^{1+k}\), \((\varDelta_0, \mathbf{H}\mathbf{q}_0)\), \((\varDelta_1, \mathbf{H}\mathbf{q}_1)\), and \((\varDelta_2, \mathbf{H}\mathbf{q}_2)\) are colinear, so \((\varDelta_0, \mathbf{q}_0), (\varDelta_1, \mathbf{q}_1), (\varDelta_2, \mathbf{q}_2)\) would violate bad event 2. \(\square\)

The previous lemma applies to an arbitrary set \(S\) and therefore includes bad event 1. For the response set supplied by Lemma 10.19, this event is impossible because that set is the graph of a partial response function and two points with the same challenge necessarily have the same response.

**Corollary 10.27 (Affine extraction).** Assuming the input-length condition of Lemma 4.6, namely \(\ell + d_{\mathsf{zk}} - 1 \le 2^{12}\), let \(\varepsilon_{\mathsf{v}} := 2^{-4\lambda}(1 + 2^{-4})\) be the almost-universality error of \(\mathsf{VOLEHash}\). Given a commitment attempt \(t\), let

\[
\mathbf{S}_t = \{(\varDelta, \mathsf{Resp}_t(\varDelta)) \mid \mathsf{Resp}_t(\varDelta) \neq \bot\}
\]

<!-- PDF page 99 -->

be the response graph supplied by Lemma 10.19. For a response

\[
\mathbf{q} = (\mathbf{Q}, \bar{\mathbf{q}}_0, \ldots, \bar{\mathbf{q}}_{n_{\mathsf{mask}}-1}) \in \mathbb{K}^{\ell + n_{\mathsf{mask}}},
\]

let \(\mathbf{H}_{\mathsf{chall}_1}\mathbf{q}\) denote the value obtained by applying \(\mathsf{VOLEHash}\) with challenge \(\mathsf{chall}_1\) to the exact input split used by the verifier, namely

\[
\mathbf{H}_{\mathsf{chall}_1}\mathbf{q} := \mathsf{VOLEHash}\left(\mathsf{chall}_1, ((\mathbf{Q}[0], \ldots, \mathbf{Q}[\ell - 1], \bar{\mathbf{q}}_0, \ldots, \bar{\mathbf{q}}_{d_{\mathsf{zk}}-2}), (\bar{\mathbf{q}}_{d_{\mathsf{zk}}-1}, \bar{\mathbf{q}}_{d_{\mathsf{zk}}}, \bar{\mathbf{q}}_{d_{\mathsf{zk}}+1}, \bar{\mathbf{q}}_{d_{\mathsf{zk}}+2}))\right).
\]

After \(\mathsf{chall}_1\) and \((\widetilde{\mathbf{u}}, \mathbf{D})\) have been fixed, set

\[
(\mathbf{u}^\star_t, \mathbf{v}^\star_t) := \mathcal{E}_{\mathrm{KOS},\mathbf{S}_t}(\mathbf{H}_{\mathsf{chall}_1}, \widetilde{\mathbf{u}}, \mathbf{D}).
\]

Except with probability at most

\[
\varepsilon_{\mathsf{KOS},t} \le \varepsilon_{\mathsf{v}} \binom{\lvert \mathbf{S}_t \rvert}{3}
\]

over the choice of \(\mathsf{chall}_1\), every \((\varDelta, \mathbf{q}) \in \mathbf{S}_t\) satisfying

\[
\mathbf{H}_{\mathsf{chall}_1}\mathbf{q} = \mathbf{D} + \varDelta\widetilde{\mathbf{u}}
\]

also satisfies \(\mathbf{q} = \mathbf{v}^\star_t + \varDelta\mathbf{u}^\star_t\).

*Proof.* The graph \(\mathbf{S}_t\) is fixed before \(\mathsf{chall}_1\) and satisfies \(\lvert \mathbf{S}_t \rvert \le 2^{\lambda - w_{\mathsf{grind}}}\) by Lemma 10.19. Since \(\mathbf{S}_t\) is a graph, bad event 1 of Lemma 10.26 is impossible. By Lemma 4.6, \(\mathsf{VOLEHash}\) is \(\varepsilon_{\mathsf{v}}\)-almost universal under the stated length condition, so only bad event 2 remains, with probability at most \(\varepsilon_{\mathsf{v}}\binom{\lvert \mathbf{S}_t \rvert}{3}\). \(\square\)

### 10.7 Overview of the security proof

We now argue security of the overall signature scheme, where we prove that it is \(\mathsf{EUF\text{-}CMA}\) secure. We therefore begin by defining \(\mathsf{EUF\text{-}CMA}\) security as well as the related \(\mathsf{EUF\text{-}KO}\) notion.

**Definition 10.28 (EUF-CMA and EUF-KO Security).** A signature scheme \(\mathsf{SIG} = (\mathsf{KeyGen}, \mathsf{Sign}, \mathsf{Verify})\) is existentially unforgeable against chosen message attacks (EUF-CMA) (resp. existentially unforgeable against key-only attacks (EUF-KO)) in the random oracle model if any PPT adversary has at most negligible advantage of winning the EUF-CMA (resp. EUF-KO) security game (Figure 10.1). We denote by \(\mathsf{AdvEUFCMA}^{\mathsf{SIG}}_{\mathcal{A}} = \Pr[\mathsf{ExpEUFCMA}^{\mathsf{SIG}}_{\mathcal{A}} = 1]\) (resp. \(\mathsf{AdvEUFKO}^{\mathsf{SIG}}_{\mathcal{A}} = \Pr[\mathsf{ExpEUFKO}^{\mathsf{SIG}}_{\mathcal{A}} = 1]\)) the advantage of an adversary \(\mathcal{A}\).

\(\boxed{\mathsf{ExpEUFCMA}}\) \(\mathsf{ExpEUFKO}\)

1: \(\mathcal{M} := \emptyset\) \
2: \((\mathsf{sk}, \mathsf{pk}) \leftarrow \mathsf{KeyGen}^{\mathsf{H}}(\mathtt{param}, \mathtt{param}_{\mathsf{OWF}})\) \
3: \((\mathsf{msg}, \sigma) \leftarrow \mathcal{A}^{\mathsf{H}\boxed{\scriptstyle ,\mathsf{OSign}}}(\mathtt{param}, \mathtt{param}_{\mathsf{OWF}}, \mathsf{pk})\) \
4: **return** \(\mathsf{Verify}^{\mathsf{H}}(\mathsf{msg}, \mathsf{pk}, \sigma; \mathtt{param}, \mathtt{param}_{\mathsf{OWF}}) \wedge \mathsf{msg} \notin \mathcal{M}\)

\(\mathsf{OSign}(\mathsf{msg})\)

1: \(\mathcal{M} := \mathcal{M} \cup \{\mathsf{msg}\}\) \
2: **return** \(\mathsf{SIG}.\mathsf{Sign}(\mathsf{sk}, \mathsf{msg})\)

**Fig. 10.1:** The \(\boxed{\mathsf{EUF\text{-}CMA}}\) and \(\mathsf{EUF\text{-}KO}\) security experiments in the random oracle model; \(\mathsf{H}\) is a shorthand for any number of random oracles. Only for \(\mathsf{EUF\text{-}CMA}\) does \(\mathcal{A}\) get access to \(\mathsf{OSign}\).

Our \(\mathsf{EUF\text{-}CMA}\) proof works in the following steps:

<!-- PDF page 100 -->

1. We first build a reduction from EUF-CMA security (which allows an attacker to query signatures) to EUF-KO security (where forgeries must be provided given only the public key).
2. We replace the public key with a public key that, with high probability, does not form a valid OWF instance.
3. We turn the resulting EUF-KO forgeries into an attack on the interactive proof (IP) underlying FAEST. Because the OWF instance is likely invalid, the attacker must break the soundness of the proof system.
4. We turn the IP into an IOP by using an inefficient extractor to obtain the underlying VOLE correlations (which become IOP strings).
5. Finally, we show Round-by-Round (RBR) soundness of this IOP.

We first give an overview and provide the full proof in Sections 10.8, 10.9, and 10.10.

*\(\mathsf{EUF\text{-}CMA}\) to \(\mathsf{EUF\text{-}KO}\).* We begin with what is a standard technique, namely emulating a signing oracle without access to the signing key by using that FAEST is an honest-verifier zero-knowledge proof. Simulating a signature can be done by running an honest-verifier zero-knowledge simulator and programming the simulated challenges into the Fiat–Shamir random oracles \(\mathsf{H}^1_2, \mathsf{H}^2_2, \mathsf{H}^3_2\). By assumption, the resulting proofs are indistinguishable from real signatures except that programming of the random oracles may fail. We note here a technical detail in our proof, namely, that the fixed blocksize of 128 bits of AES necessitates a “divergence based” approach for hiding and simulatability, and relies on the upper bound of \(2^{64}\) signature queries, independent of the security parameter. To address that programming of random oracles does not lead to aborts, we use the unpredictability of BAVC commitments: because the adversary will not have queried the input belonging to the programmed output beforehand if it is unpredictable, it can actually be programmed.

Aside from this, the reduction from EUF-CMA to EUF-KO is standard and is summarized in the following theorem, which is proven in Section 10.10.

**Theorem 10.29.** Let \(\rho\) be chosen uniformly at random on every signing invocation. Let \(\mathsf{H}_0, \mathsf{H}_1, \mathsf{H}^0_2, \mathsf{H}^1_2, \mathsf{H}^2_2, \mathsf{H}^3_2, \mathsf{H}_4\) and \(\mathsf{H}_5\) be modeled as random oracles and let \(\mathsf{H}_3\) be a PRF. Then, for every PPT adversary \(\mathcal{A}\) making at most \(Q_{\mathsf{sig}} \le 2^{64}\) signing queries and \(Q_0\), \(Q_1\), \(Q_{2,0}\), \(Q_{2,1}\), \(Q_{2,2}, Q_{2,3}, Q_4, Q_5\) queries to the respective random oracles, there exists a PPT \(\mathsf{EUF\text{-}KO}\) adversary \(\mathcal{A}'\) such that

\[
\mathsf{AdvEUFCMA}^{\mathsf{FAEST}}_{\mathcal{A}}[Q_{\mathsf{sig}}] \le 2\mathsf{AdvEUFKO}^{\mathsf{FAEST}}_{\mathcal{A}'} + \varepsilon_{\mathsf{CMA}},
\]

where \(\varepsilon_{\mathsf{CMA}}\) is the complete reduction loss stated in Theorem 10.42.

*Moving to Unconditional Soundness.* For FAEST and FAEST-EM, the key generation algorithm \(\mathsf{KeyGen}\) excludes keys with bits \(\mathbf{k}[0] = \mathbf{k}[1] = 1\). Thus, \(\frac{\mathsf{dom}(\mathsf{OWF})}{\mathsf{cod}(\mathsf{OWF})} \le \frac{3}{4}\) and \(\left(1 - \frac{\mathsf{dom}(\mathsf{OWF})}{\mathsf{cod}(\mathsf{OWF})}\right)^{-1} \le 4\).

Each signature is a Fiat-Shamir transformed VOLE-in-the-Head proof of knowledge of this secret key \(\mathbf{k}\) to the public key \(\mathsf{pk} = (\mathbf{x}, \mathbf{y})\). The proven relation asserts \(\mathsf{OWF}_{\mathbf{x}}(\mathbf{k}) = \mathbf{y}\) and \(\mathbf{k}[0] \cdot \mathbf{k}[1] = 0\), and hence at least \(\frac{1}{4}\)th of all \(\mathbf{y}\) have no preimage.

Our reduction switches to such a \(\mathsf{pk}\), for which there exists no secret key and the statement is false. This allows us to reduce to *soundness instead of knowledge soundness*, permitting the use of an inefficient extractor in the security argument. We describe this approach in more detail in Section 10.8. This diverts from the original analysis of FAEST and follows an idea of Katz and Wang [KW03].

<!-- PDF page 101 -->

*Proving \(\mathsf{EUF\text{-}KO}\) Security.* Our security reduction for EUF-KO, which we fully describe in Section 10.9, goes through several steps to eventually reduce security of the Fiat–Shamir transformed VOLE-in-the-Head proof system to the round-by-round soundness of a interactive oracle proof (IOP):

1. In Lemma 10.36 we convert any attacker successfully generating EUF-KO forgeries into an attacker that wins in a state restoration-sound (SRS) interactive proof security game. Note that this conversion is standard as SRS can be seen as an interactive analogue of Fiat-Shamir NIZKs. The verifier of this SRS game is constructed as an interactive version of the FAEST signature verification algorithm. To build the attacker against the SRS game, we follow a known strategy and bound the probability that calls to the Fiat-Shamir random oracles \(\mathsf{H}^0_2, \mathsf{H}^1_2, \mathsf{H}^2_2, \mathsf{H}^3_2\) made by the EUF-KO adversary are not occurring in the order in which an honest signer performs them, or that two distinct predecessor queries produce the same chaining value.
2. Since the proven statement is false, we can run the inefficient response extractor from Lemma 10.19, which fixes a partial response function before \(\mathsf{chall}_1\). Combining this response binding with the KOS consistency check, after \(\mathsf{chall}_1\) and \((\widetilde{\mathbf{u}}, \mathbf{D})\) have been fixed, yields effective affine coefficients \((\mathbf{u}^\star, \mathbf{v}^\star)\) such that every subsequently accepted reconstruction \((\varDelta, \mathbf{q})\) satisfies \(\mathbf{q} = \mathbf{v}^\star + \varDelta\mathbf{u}^\star\). These effective correlations allow us to convert the SRS IP verifier into an SRS IOP verifier whose oracle is formed by \((\varDelta, \mathbf{q})\).
3. Finally, we prove RBR soundness of the IOP verified by the verifier constructed in the previous step. This IOP verifier only performs information-theoretic checks. We use a consistency check in the style of [KOS15] (using Lemma 10.26) for \(\mathsf{VOLEHash}\), as part of the global affine-binding argument,use \(\mathsf{ZKHash}\) (using Lemma 4.7) to compress the circuit constraints, and use the QuickSilver check [YSWW21] to check for correctness of circuit evaluation, similar to [BBD<sup>+</sup>23] (using Lemma 7.3). We then apply the theorem that round-by-round (RBR) soundness implies state-restoration soundness, finishing the proof.

The difference in FAEST and FAEST-EM for the security proof lies in the extractability assumption needed for (leaf) commitments (and the choice of OWF). For FAEST, our construction is statistically secure (in the random oracle model), but this requires a universal hash with \(3\lambda\) output length per leaf commit. For FAEST-EM, we make a stronger assumption (Definition 10.13) on \(\mathsf{PRG}_{2\lambda}\), which allows us to keep the \(2\lambda\) output length, which is minimal by the birthday bound.

### 10.8 Switching to False Statements

In this as well as Section 10.9, we prove the following theorem:

**Theorem 10.30 (FAEST is EUF-KO).** Let \(\mathsf{H}_0\), \(\mathsf{H}_1\), \(\mathsf{H}^0_2, \mathsf{H}^1_2, \mathsf{H}^2_2, \mathsf{H}^3_2, \mathsf{H}_4\) and \(\mathsf{H}_5\) be modeled as random oracles, and let \((\mathtt{param}, \mathtt{param}_{\mathsf{OWF}}, \mathtt{param}_{\mathsf{VOLE}})\) be parameters of the \(\mathsf{FAEST}\) signature. Let \(\mathcal{A}\) be an adversary which, for simplicity, runs \(\mathsf{FAEST}.\mathsf{Verify}\) on its purported forgery and outputs \(\bot\) if verification fails. Let \(Q_0\), \(Q_1\), \(Q_{2,i}\), \(Q_3\), \(Q_4\) and \(Q_5\) denote upper bounds on the number of queries of \(\mathcal{A}\) to \(\mathsf{H}_0\), \(\mathsf{H}_1\), \(\mathsf{H}^i_2\), \(\mathsf{H}_3\), \(\mathsf{H}_4\) and \(\mathsf{H}_5\), respectively. Suppose that \(\ell + d_{\mathsf{zk}} - 1 \le 2^{12}\), \(C + 1 \le 2^{13}\) and \(d_{\mathsf{zk}} \in \{7, 14\}\) and all other parameters are as required in in Lemmas 4.6 and 4.7. Set

\[
Q_{\mathsf{FS}} := Q_{2,0} + Q_{2,1} + Q_{2,2} + Q_{2,3} + 4, \quad Q_C := Q_{2,1} + 1.
\]

Then

\[
\mathbf{Adv}^{\mathsf{EUF\text{-}KO}}_{\mathcal{A}} \le \left(1 - \tfrac{\mathsf{dom}(\mathsf{OWF})}{\mathsf{cod}(\mathsf{OWF})}\right)^{-1} \cdot \left(\mathsf{AdvSnd}^{\mathsf{SIG}}_{\mathcal{B}_2} + \mathsf{AdvPRG}^{\mathsf{OWF}}_{\mathcal{B}_1}\right)
\]

<!-- PDF page 102 -->

where \(\mathsf{OWF}\) is the OWF (or more precisely, PRG) defined by \(\mathtt{param}_{\mathsf{OWF}}\), and

\[
\mathsf{AdvSnd}^{\mathsf{FAEST}}_{\mathcal{B}_2} \le \frac{Q^2_{\mathsf{FS}}}{2^{2\lambda}} + \frac{(Q_1 + Q_C)^2}{2^{2\lambda}} + \frac{\tau(Q_0 + Q_C)}{2^{\lambda}} + (Q_{2,1} + Q_{2,2} + Q_{2,3} + 8)\frac{d_{\mathsf{zk}}}{2^{\lambda}}
\]

for \(\mathsf{SIG} = \mathsf{FAEST}\) as well as

\[
\begin{aligned}
\mathsf{AdvSnd}^{\mathsf{FAEST\text{-}EM}}_{\mathcal{B}_2} \le {} & \frac{Q^2_{\mathsf{FS}}}{2^{2\lambda}} + \frac{(Q_1 + Q_C)^2}{2^{2\lambda}} + Q_C \max_t \mathsf{AdvInj}^{\mathsf{PRG}_{2\lambda}}_{\mathcal{B}_t}[L] + \\
& (Q_{2,1} + Q_{2,2} + Q_{2,3} + 8)\frac{d_{\mathsf{zk}}}{2^{\lambda}}
\end{aligned}
\]

for \(\mathsf{SIG} = \mathsf{FAEST\text{-}EM}\).

*Remark 10.31.* As in Lemma 10.19, the assumption that \(\mathcal{A}\) checks that the forgery verifies, ensures that the game does not query undefined values of any random oracle for the forgery verification. For a general \(\mathcal{A}\), we can always replace it by an \(\mathcal{A}'\) where the check is added. This modification increases the number of random oracle queries to at most \(Q_0 + 1\), \(Q_1 + \tau + 1\), \(Q_{2,1} + 1\), \(Q_{2,2} + 1\), \(Q_{2,3} + 1\) for \(\mathsf{H}_0\), \(\mathsf{H}_1\), \(\mathsf{H}^1_2\), \(\mathsf{H}^2_2\), \(\mathsf{H}^3_2\) respectively. Since \(Q_0, Q_1, Q_2 \gg \tau\), the effect on concrete security is minimal.

To show EUF-KO security, we need the following technical fact.

**Lemma 10.32.** Let \(F \colon \mathcal{K} \to \mathcal{Y}\) be a PRG and let \(\mathcal{A}\) be any (potentially unbounded) distinguisher, i.e., some predicate \(\mathcal{A} \colon \mathcal{Y} \to \{0,1\}\). Then

\[
\Pr_{y \leftarrow \mathsf{im}(F)}[\mathcal{A}(y) = 1] \le \frac{\mathsf{dom}(F)}{\mathsf{im}(F)} \cdot \Pr_{x \leftarrow \mathsf{dom}(F)}[\mathcal{A}(F(x)) = 1]
\]

At a high level, Lemma 10.32 relates the uniform distribution over the image of the PRG \(F\) and its image distribution, and allows us to switch from the former to the latter.

*Proof.* Since any predicate \(\mathcal{A}\) defines a set \(E = \{\mathcal{A}(y) = 1\} \subseteq \mathcal{Y}\), the claim will follow from \(\infty\)-divergence (Lemma 10.9) of the probability distributions \(I\) and \(J\) over \(\mathcal{Y}\), where \(I\) is the uniform distribution over \(\mathsf{im}(F)\) and \(J\) is the distribution given by \(F(x)\) for uniform \(x \leftarrow \mathcal{X}\). Clearly, if \(\Pr[I = y] = 0\) then also \(\Pr[J = y] = 0\), hence \(\Pr[I = y]/\Pr[J = y] \le \infty\). Moreover, for \(y \in \mathsf{supp}(I)\), we have \(\Pr[I = y] = \frac{1}{\lvert \mathsf{im}(F) \rvert}\) and \(\Pr[J = y] \ge \frac{1}{\lvert \mathsf{dom}(F) \rvert}\). Thus

\[
\frac{\Pr[I = y]}{\Pr[J = y]} \le \frac{\lvert \mathsf{dom}(F) \rvert}{\lvert \mathsf{im}(F) \rvert}
\]

and the claim follows by Lemma 10.9. \(\square\)

*Proof of Theorem 10.30.* We argue via game hops. We prove the result for FAEST first, and then explain what changes for FAEST-EM. We write \(\mathsf{G}_i\) for the output of the \(i\)-th game.

**Game** \(\mathsf{G}_0\)**:** This is the real EUF-KO security game. As in the EUF-KO game, we let \(\mathsf{sk}\), \(\mathsf{pk}\) be the generated challenge secret and public key, respectively. We have

\[
\Pr[\mathsf{G}_0 = 1] = \mathsf{AdvEUFKO}^{\mathsf{FAEST}}_{\mathcal{A}}
\]

**Game** \(\mathsf{G}_1\)**:** In this game, we change \(\mathsf{pk} := (\mathbf{x}, \mathbf{y})\) from honestly generated to truly random, i.e., to \(\mathbf{x} \leftarrow \{0,1\}^{N_{\mathsf{st\text{-}bits}}}\), \(\mathbf{y} \leftarrow \{0,1\}^{N_{\mathsf{st\text{-}bits}}}\). By a straightforward reduction to PRG security, we obtain an adversary whose running time is roughly that of the EUF-KO game. We have

\[
\lvert \Pr[\mathsf{G}_1 = 1] - \Pr[\mathsf{G}_0 = 1] \rvert \le \mathsf{AdvPRG}^{\mathsf{OWF}}_{\mathcal{B}_1}[1]
\]

<!-- PDF page 103 -->

as there is a straightforward reduction to a distinguisher \(\mathcal{B}_1\) which gets a single sample \(\mathbf{y}\) that is either the OWF-output \(\mathbf{y} = \mathsf{OWF}_{\mathbf{x}}(\mathbf{k}) := F_{\mathbf{k}}(\mathbf{x})\) (for secret \(\mathbf{k} \leftarrow \{0,1\}^{\lambda}\) and public parameters \(\mathbf{x} \leftarrow \{0,1\}^{N_{\mathsf{st\text{-}bits}}}\)) or a random \(\mathbf{y} \leftarrow \{0,1\}^{N_{\mathsf{st\text{-}bits}}}\).

**Splitting Game** \(\mathsf{G}_1\)**:** Now, we derive a bound on the probability \(\Pr[\mathsf{G}_1 = 1]\) by distinguishing two events: The event \(I\), that \(\mathbf{y} \in \mathsf{im}(\mathsf{OWF}_{\mathbf{x}})\), i.e., \((\mathbf{x}, \mathbf{y})\) is a valid public key, and the negated event \(\neg I\), where there exists no key such that \(F_{\mathbf{k}}(\mathbf{x}) = \mathbf{y}\).

Define \(\mathsf{G}^*_1\) as \(\mathsf{G}_1\), except that it returns 0 if \(\mathsf{pk}\) is valid, i.e., \(\mathsf{pk} \in \mathcal{L}_{\mathcal{R}}\) is language of public keys. Observe that

\[
p = \Pr[\mathsf{G}^*_1 = 1] = \Pr[\mathsf{G}_1 = 1 \wedge \neg I]
\]

and \(\mathsf{G}^*_1\) is exactly the experiment in Corollary 10.41 and \(p\) the respective success probabilty. It follows that

\[
\Pr[\mathsf{G}_1 = 1 \mid \neg I] = \frac{\Pr[\mathsf{G}^*_1 = 1]}{\Pr[\neg I]},
\]

by conditional probability and since the game outputs 0 if \(\mathsf{pk} \in \mathcal{L}\), i.e., if \(I\) occurs. On the other hand, we have from Lemma 10.32

\[
\Pr[\mathsf{G}_1 = 1 \mid I] \le \frac{\lvert \mathsf{dom}(\mathsf{OWF}) \rvert}{\lvert \mathsf{im}(\mathsf{OWF}_{\mathbf{x}}) \rvert} \cdot \Pr[\mathsf{G}_0 = 1]
\]

the left hand side is \(\mathsf{G}_1\) with a uniformly random image \(\mathbf{y}\) of \(\mathsf{OWF}_{\mathbf{x}}\) and the right hand side is the distribution of \(\mathbf{y}\) under \(\mathsf{OWF}_{\mathbf{x}}\). Note that we omit \(\mathbf{x}\) from domain and codomain of \(\mathsf{OWF}\), since these are independent of the parameter \(\mathbf{x}\). Thus, we derive

\[
\begin{aligned}
\Pr[\mathsf{G}_1 = 1] &= \Pr[I] \cdot \Pr[\mathsf{G}_1 = 1 \mid I] + \Pr[\neg I] \cdot \Pr[\mathsf{G}_1 = 1 \mid \neg I] \\
&\le \Pr[I] \cdot \frac{\lvert \mathsf{dom}(\mathsf{OWF}) \rvert}{\lvert \mathsf{im}(\mathsf{OWF}_{\mathbf{x}}) \rvert} \Pr[\mathsf{G}_0 = 1] + \Pr[\neg I] \cdot \frac{\Pr[\mathsf{G}^*_1 = 1]}{\Pr[\neg I]} \\
&\le \frac{\lvert \mathsf{dom}(\mathsf{OWF}) \rvert}{\lvert \mathsf{cod}(\mathsf{OWF}) \rvert} \Pr[\mathsf{G}_0 = 1] + \Pr[\mathsf{G}^*_1 = 1]
\end{aligned}
\]

where the last step uses \(\Pr[I] = \frac{\lvert \mathsf{im}(\mathsf{OWF}_{\mathbf{x}}) \rvert}{\lvert \mathsf{cod}(\mathsf{OWF}) \rvert}\). (This holds, since a uniformly random \(\mathsf{pk} \leftarrow \mathsf{cod}(\mathsf{OWF})\) lies in \(\mathsf{im}(\mathsf{OWF})\) with probability \(\frac{\lvert \mathsf{im}(\mathsf{OWF}_{\mathbf{x}}) \rvert}{\lvert \mathsf{cod}(\mathsf{OWF}) \rvert}\).) By the first game hop, we have

\[
\Pr[\mathsf{G}_0 = 1] \le \Pr[\mathsf{G}_1 = 1] + \mathsf{AdvPRG}^{\mathsf{OWF}}_{\mathcal{B}_1} \le \frac{\mathsf{dom}(\mathsf{OWF})}{\mathsf{cod}(\mathsf{OWF})} \Pr[\mathsf{G}_0 = 1] + \Pr[\mathsf{G}^*_1 = 1] + \mathsf{AdvPRG}^{\mathsf{OWF}}_{\mathcal{B}_1}
\]

and resolving for \(\Pr[\mathsf{G}_0 = 1]\) yields

\[
\Pr[\mathsf{G}_0 = 1] \le \frac{1}{1 - \frac{\mathsf{dom}(\mathsf{OWF})}{\mathsf{cod}(\mathsf{OWF})}} \cdot \big(\Pr[\mathsf{G}^*_1 = 1] + \mathsf{AdvPRG}^{\mathsf{OWF}}_{\mathcal{B}_1}\big) \tag{12}
\]

which yields the claim after plugging in the advantage bound for \(\Pr[\mathsf{G}^*_1]\) from Corollary 10.41. \(\square\)

### 10.9 EUF-KO

Throughout this section, as in Section 10.5.1, \(\mathsf{H}_5\) is treated as a fixed public function that all algorithms and adversaries evaluate directly (rather than as a random oracle). No argument here relies on its randomness, and all statements also hold for every possible choice of a random oracle \(\mathsf{H}_5\).

<!-- PDF page 104 -->

\(\mathsf{Exp}^{\mathrm{sr}}_{\mathrm{IP}}((s_i)_{i \in [\mathsf{k}]}, \mathsf{rnd}, \tilde{\mathcal{P}}^{\mathrm{sr}}_{\mathrm{IP}})\)

1: \(\mathsf{H} \leftarrow \mathcal{UF}(2\lambda)\) \
2: **while** \(\tilde{\mathcal{P}}^{\mathrm{sr}}_{\mathrm{IP}}\) doesn’t exit: \
3: &emsp; \({\tilde{\mathcal{P}}^{\mathrm{sr}}_{\mathrm{IP}}}^{\,\mathsf{H}}\) outputs \((\mathbb{x}, (\alpha_1, \ldots, \alpha_i), (\mathsf{st}_1, \ldots, \mathsf{st}_i))\) where \(\mathsf{st}_i \in \{0,1\}^{s_i}\) \
4: &emsp; Set \(\rho_i \leftarrow \mathsf{rnd}_i(\mathbb{x}, (\alpha_1, \ldots, \alpha_i), (\mathsf{st}_1, \ldots, \mathsf{st}_i))\) \
5: &emsp; Give \(\rho_i\) to \({\tilde{\mathcal{P}}^{\mathrm{sr}}_{\mathrm{IP}}}^{\,\mathsf{H}}\) \
6: \({\tilde{\mathcal{P}}^{\mathrm{sr}}_{\mathrm{IP}}}^{\,\mathsf{H}}\) exits with output \((\mathbb{x}, (\alpha_i)_{i \in [\mathsf{k}]}, (\mathsf{st}_i)_{i \in [\mathsf{k}]})\) \
7: **for** \(i \in [\mathsf{k}]\), set \(\rho_i \leftarrow \mathsf{rnd}_i(\mathbb{x}, (\alpha_1, \ldots, \alpha_i), (\mathsf{st}_1, \ldots, \mathsf{st}_i))\) \
8: **return** \((\mathbb{x}, (\alpha_i)_{i \in [\mathsf{k}]}, (\mathsf{st}_i)_{i \in [\mathsf{k}]}, (\rho_i)_{i \in [\mathsf{k}]})\)

**Fig. 10.2:** The state-restoration game for IPs.

\(\mathcal{V}^{\mathsf{H}_0, \mathsf{H}_1, \mathsf{H}_4}_{\mathrm{IP}}(\mathbb{x}, (\alpha_1, \ldots, \alpha_4), (\rho_1, \ldots, \rho_4))\)

1. **Parse the input and check grinding.**
   - Write \(\mathbb{x} = (\mathsf{pk}, \mathtt{param}, \mathtt{param}_{\mathsf{OWF}}, \mathtt{param}_{\mathsf{VOLE}})\), \(\alpha_1 = (\mu \Vert \mathsf{com} \Vert \mathbf{c}_1 \Vert \ldots \Vert \mathbf{c}_{\tau-1} \Vert \mathbf{c}_{\mathsf{mult}} \Vert \mathsf{iv}^{\mathsf{pre}})\), \(\alpha_2 = (\widetilde{\mathbf{u}} \Vert \mathbf{D} \Vert \mathbf{d})\), \(\alpha_3 = (\tilde{a}_0 \Vert \ldots \Vert \tilde{a}_{d_{\mathsf{zk}}-1})\), \(\alpha_4 = (\mathsf{decom}_I)\).
   - Set \(\mathsf{chall}_1 := \rho_1, \mathsf{chall}_2 := \rho_2, \mathsf{chall}_3 := \rho_3\).
   - Set \(\mathsf{iv} \leftarrow \mathsf{H}_4(\mathsf{iv}^{\mathsf{pre}} \Vert \mu)\).
   - Check \(w_{\mathsf{grind}}\) trailing bits of \(\mathsf{chall}_3\). If they are not all zero, return false.
2. **Reconstruct the VOLE Commitments.**
   - Compute \((\widetilde{\mathsf{com}}, \mathbf{Q}, (\overline{\mathbf{q}}_m)_{m \in [0..n_{\mathsf{mask}})}, \varDelta) \leftarrow \mathsf{VOLEReconstruct}(\mathsf{chall}_3, \mathsf{decom}_I, \mathbf{c}_1, \ldots, \mathbf{c}_{\tau-1}, \mathbf{c}_{\mathsf{mult}}, \mathsf{iv}; \mathtt{param}, \mathtt{param}_{\mathsf{VOLE}})\).
   - If \(\mathsf{VOLEReconstruct}\) outputs \(\bot\) or \(\widetilde{\mathsf{com}} \neq \mathsf{com}\), return false.
3. **Hash the VOLE Tags.**
   - Set \(\mathbf{Q}^{\mathsf{h}}_0 := (\mathbf{Q}[0], \ldots, \mathbf{Q}[\ell - 1], \bar{\mathbf{q}}_0, \ldots, \bar{\mathbf{q}}_{d_{\mathsf{zk}}-2})\) and \(\mathbf{Q}^{\mathsf{h}}_1 := (\bar{\mathbf{q}}_{d_{\mathsf{zk}}-1}, \bar{\mathbf{q}}_{d_{\mathsf{zk}}}, \bar{\mathbf{q}}_{d_{\mathsf{zk}}+1}, \bar{\mathbf{q}}_{d_{\mathsf{zk}}+2})\).
   - Compute \(\widetilde{\mathbf{Q}} := \mathsf{VOLEHash}(\mathsf{chall}_1, (\mathbf{Q}^{\mathsf{h}}_0, \mathbf{Q}^{\mathsf{h}}_1)) \in \mathbb{F}^4_{2^\lambda}\)
4. **Combine with \(\widetilde{\mathbf{u}}\).** \
   If \(\mathbf{D} \neq \widetilde{\mathbf{Q}} + \varDelta \cdot \widetilde{\mathbf{u}}\) then return false.
5. **Verify the QuickSilver (or AES) Proof.** \
   Compute

   \[
   \widehat{a}_0 \leftarrow \mathsf{ZK}.\mathsf{OWFVerify}(\mathbf{d}, \mathbf{Q}, (\bar{\mathbf{q}}_j)_{j \in [0..d_{\mathsf{zk}}-1)}, \mathsf{pk}, \mathsf{chall}_2, \varDelta, \tilde{a}_1, \ldots, \tilde{a}_{d_{\mathsf{zk}}-1}; \mathtt{param}, \mathtt{param}_{\mathsf{OWF}}).
   \]

6. **Check Consistency.** \
   If \(\widehat{a}_0 = \tilde{a}_0\) return true, otherwise false.

**Figure 10.3:** The FAEST interactive proof verifier.

**10.9.1 Interactive proof induced by FAEST** We present the IP derived from the FAEST signature scheme. For \(k \in \mathbb{N}\), let denote the set of \(\mathcal{UF}(k)\) of functions from \(\{0,1\}^*\) to \(\{0,1\}^k\), and sampling from \(\mathcal{UF}(k)\) is implemented via lazy sampling.

**Definition 10.33 ([CY24, Definition 13.2.1]).** The state-restoration experiment for \(\mathrm{IP} = (\mathcal{P}_{\mathrm{IP}}, \mathcal{V}_{\mathrm{IP}})\), in the random oracle model, with salt sizes \(s_i \in \mathbb{N}\), randomness functions \(\mathsf{rnd} = (\mathsf{rnd}_i)_{i \in [\mathsf{k}]} \in (\mathcal{UF}(\mathsf{r}_i))_{i \in [\mathsf{k}]}\), and IP state-restoration prover \(\tilde{\mathcal{P}}^{\mathrm{sr}}_{\mathrm{IP}}\) is defined in Figure 10.2. We say that \(\tilde{\mathcal{P}}^{\mathrm{sr}}_{\mathrm{IP}}\) is \(t\)-move if it exits the **while** loop after at most \(t\) iterations.

**Definition 10.34 ([CY24, Definition 13.2.2]).** \(\mathrm{IP} = (\mathcal{P}_{\mathrm{IP}}, \mathcal{V}_{\mathrm{IP}})\) has state-restoration soundness error \(\epsilon^{\mathrm{sr}}_{\mathrm{IP}}\) if for every \((s_i)_{i \in [\mathsf{k}]} \in \mathbb{N}^{\mathsf{k}}\), move budget \(t \in \mathbb{N}\), and \(t\)-move malicious IP state-restoration prover \(\tilde{\mathcal{P}}^{\mathrm{sr}}_{\mathrm{IP}}\),

\[
\Pr\left[\begin{array}{l}
\mathbb{x} \notin \mathcal{L}\,(\mathcal{R}) \\
\wedge\, \mathcal{V}_{\mathrm{IP}}(\mathbb{x}, (\alpha_i)_{i \in [\mathsf{k}]}, (\rho_i)_{i \in [\mathsf{k}]}) = 1 \\
\,
\end{array} \middle\vert \begin{array}{c}
\mathsf{rnd} = (\mathsf{rnd}_i)_{i \in [\mathsf{k}]} \leftarrow (\mathcal{UF}(\mathsf{r}_i))_{i \in [\mathsf{k}]} \\
(\mathbb{x}, (\alpha_i)_{i \in [\mathsf{k}]}, (\mathsf{st}_i)_{i \in [\mathsf{k}]}, (\rho_i)_{i \in [\mathsf{k}]}) \leftarrow \\
\mathsf{Exp}^{\mathrm{sr}}_{\mathrm{IP}}((s_i)_{i \in [\mathsf{k}]}, \mathsf{rnd}, \tilde{\mathcal{P}}^{\mathrm{sr}}_{\mathrm{IP}})
\end{array}\right] \le \epsilon^{\mathrm{sr}}_{\mathrm{IP}}((s_i)_{i \in [\mathsf{k}]}, t)
\]

In Figure 10.3 we define the IP verifier \(\mathcal{V}_{\mathrm{IP}}\) with \(\mathsf{k} = 4\) for FAEST explicitly. Note that, when interacting with any honest prover, the protocol running with \(\mathcal{V}_{\mathrm{IP}}\) has a very

<!-- PDF page 105 -->

large completeness loss. This is because \(\mathsf{chall}_3\) must be zero in the last \(w_{\mathsf{grind}}\) bits, which is only true with small probability in the honest SRS experiment from Definition 10.33. This is, however, of no importance for the proof, which only considers a reduction to the state-restoration soundness of the FAEST IP.

**10.9.2 From EUF-KO to SR soundness** We begin with a proposition that we need in the construction of the reduction:

**Proposition 10.35 (Random oracle list game).** Let \(n \in \mathbb{N}\) and for \(i \in \{0, \ldots, n+1\}\) let \(\mathcal{Y}_i, \mathcal{Y}'_i \subset \{0,1\}^*\) be finite sets. For each \(i \in \{0, \ldots, n\}\) let \(H_i \colon \mathcal{Y}_i \times \mathcal{Y}'_i \to \mathcal{Y}_{i+1}\) be a random oracle. Define \(Y = \min_{i=1}^{n} \lvert \mathcal{Y}_i \rvert\).

Consider the following game with an adversary \(\mathcal{B}\): For \(i \in [1..n]\) the game keeps track of initially empty lists \(L_i \subset \mathcal{Y}_i\) and proceeds as follows: For \(i \in \{0, \ldots, n\}\) the adversary can (repeatedly) query each \(H_i\) on an input \(x, x'\), producing an output \(y\):

1. When querying \(y = H_i(x, x')\), if \(i < n \wedge y \in L_{i+1}\) and \(H_i(x, x')\) was not queried before, then the adversary wins.
2. Thereafter if \(i \ge 1\) then add \(x\) to \(L_i\).

Let \(\mathcal{B}\) be an adversary which makes at most \(Q\) queries to the oracles \(H_0, \ldots, H_n\). Then the probability that \(\mathcal{B}\) wins is bounded by

\[
Q^2/(2 \cdot Y).
\]

*Proof of Proposition 10.35.* Clearly, \(\mathcal{B}\) can only win by querying \(H_0, \ldots, H_{n-1}\). Moreover, it can only win for a *fresh* query. At the first query, the adversary cannot win because each \(L_i\) is empty. At the second query, it can win with probability at most \(\max_{i=1}^{n} \frac{1}{\lvert \mathcal{Y}_i \rvert} \le 1/Y\) if the previous query was to \(H_1, \ldots, H_n\). This is because the output of the oracle to which the query is now made is uniformly random in the respective \(\mathcal{Y}_i\) and will match the single element on a list (if it exists) with probability \(1/\lvert \mathcal{Y}_i \rvert\). At the third query, this probability is at most \(\max_{i=1}^{n} \frac{2}{\lvert \mathcal{Y}_i \rvert} \le 2/Y\) as the chance is maximal if both previous queries where to the same \(H_i\). By a union bound, \(\mathcal{B}\) will win during any of the queries with probability at most

\[
\sum_{i=1}^{Q} \frac{i-1}{Y} \le \frac{Q^2}{2 \cdot Y} .
\]

\(\square\)

We now prove that any attacker against the EUF-KO security of FAEST can be used to construct an attacker against an SRS IP with verifier \(\mathcal{V}_{\mathrm{IP}}\).

**Lemma 10.36.** Let \(\mathcal{R}\) be the relation such that \((\mathbb{x}, \mathbb{w}) \in \mathcal{R}\) if \(\mathbb{x}\) is a public key and \(\mathbb{w}\) the corresponding signing key for the FAEST signature scheme (with parameters \(\mathtt{param}, \mathtt{param}_{\mathsf{OWF}}, \mathtt{param}_{\mathsf{VOLE}}\) which will be left implicit). Let \(\mathcal{A}\) be an algorithm with access to random oracles \(\mathsf{H}_0, \mathsf{H}_1, \mathsf{H}_2^0, \mathsf{H}_2^1, \mathsf{H}_2^2, \mathsf{H}_2^3, \mathsf{H}_3, \mathsf{H}_4\) playing the EUF-KO game of Definition 10.28 with random public key \(\mathbf{x} \leftarrow \{0,1\}^{N_{\mathsf{st\text{-}bits}}},\ \mathbf{y} \leftarrow \{0,1\}^{\beta N_{\mathsf{st\text{-}bits}}},\ \mathsf{pk} := (\mathbf{x}, \mathbf{y})\). Suppose \(\mathcal{A}\) wins the EUF-KO game for \(\mathsf{pk} \notin \mathcal{L}_{\mathcal{R}}\) with probability

\[
p = \Pr[\mathsf{ExpEUFRK}_{\mathcal{A}}^{\mathsf{SIG}}(\mathsf{pk}) = 1 \wedge \mathsf{pk} \notin \mathcal{L}_{\mathcal{R}} \mid \mathbf{x} \leftarrow \{0,1\}^{N_{\mathsf{st\text{-}bits}}},\ \mathbf{y} \leftarrow \{0,1\}^{\beta N_{\mathsf{st\text{-}bits}}},\ \mathsf{pk} := (\mathbf{x}, \mathbf{y})].
\]

Suppose further that \(\mathcal{A}\) makes at most \(Q_{2,0}, Q_{2,1}, Q_{2,2}, Q_{2,3}\) queries to each of the random oracles \(\mathsf{H}_2^0, \mathsf{H}_2^1, \mathsf{H}_2^2, \mathsf{H}_2^3\), respectively. Set \((s_1, s_2, s_3, s_4) := (2\lambda, 8\lambda + 64, 3\lambda + 96, 0)\). Then there exists a 4-round probabilistic algorithm \(\tilde{\mathcal{P}}_{\mathrm{IP}}^{\mathrm{sr}}\) for the relation \(\mathcal{R}\) with access to the random oracles \(\mathsf{H}_0, \mathsf{H}_1, \mathsf{H}_2^0, \mathsf{H}_3, \mathsf{H}_4\) that wins the state-restoration game of Definition 10.34 with probability

\[
\epsilon^{\mathrm{sr}}_{(\tilde{\mathcal{P}}_{\mathrm{IP}}^{\mathrm{sr}}, \mathcal{V}_{\mathrm{IP}})}((s_i)_{i \in [4]}, Q_{2,1} + Q_{2,2} + Q_{2,3} + 3) \ge p - (Q_{2,0} + Q_{2,1} + Q_{2,2} + Q_{2,3} + 4)^2 / 2^{2\lambda}
\]

<!-- PDF page 106 -->

against \(\mathcal{V}_{\mathrm{IP}}\). Moreover, \(\tilde{\mathcal{P}}_{\mathrm{IP}}^{\mathrm{sr}}\) makes at most \(Q_{2,1} + Q_{2,2} + Q_{2,3} + 3\) moves in the SRS game and its running time is roughly that of \(\mathcal{A}\).

*Proof.* We define a malicious prover \(\tilde{\mathcal{P}}_{\mathrm{IP}}^{\mathrm{sr}}\) against the state-restoration soundness based on \(\mathcal{A}\). Note that \(\mathcal{A}\) is non-interactive and interacts with the random oracles \(\mathsf{H}_0, \mathsf{H}_1, \mathsf{H}_2^0, \mathsf{H}_2^1, \mathsf{H}_2^2, \mathsf{H}_2^3, \mathsf{H}_3, \mathsf{H}_4\) during the EUF-KO game. \(\tilde{\mathcal{P}}_{\mathrm{IP}}^{\mathrm{sr}}\) is defined for an interactive game, where the messages from the SRS experiment will replace the responses from \(\mathsf{H}_2^1, \mathsf{H}_2^2, \mathsf{H}_2^3\).

Initially, \(\tilde{\mathcal{P}}_{\mathrm{IP}}^{\mathrm{sr}}\) samples \(\mathbf{x} \leftarrow \{0,1\}^{N_{\mathsf{st\text{-}bits}}}\), \(\mathbf{y} \leftarrow \{0,1\}^{\beta N_{\mathsf{st\text{-}bits}}}\), and \(\mathsf{pk} := (\mathbf{x}, \mathbf{y})\), just as in EUF-KO with random public key. Then, \(\tilde{\mathcal{P}}_{\mathrm{IP}}^{\mathrm{sr}}\) starts \(\mathcal{A}\) with the \(\mathsf{pk}\) as well as \(\mathtt{param}, \mathtt{param}_{\mathsf{OWF}}, \mathtt{param}_{\mathsf{VOLE}}\) as inputs. Further, \(\tilde{\mathcal{P}}_{\mathrm{IP}}^{\mathrm{sr}}\) runs the EUF-KO game with \(\mathcal{A}\) and simulates access to the random oracles. Whenever \(\mathcal{A}\) makes a query to any of \(\mathsf{H}_0, \mathsf{H}_1, \mathsf{H}_2^0, \mathsf{H}_3, \mathsf{H}_4\), the reduction \(\tilde{\mathcal{P}}_{\mathrm{IP}}^{\mathrm{sr}}\) observes it and forwards it to a random oracles it has access to itself, passing the response back to \(\mathcal{A}\). For queries to the random oracles \(\mathsf{H}_2^1, \mathsf{H}_2^2, \mathsf{H}_2^3\), the reduction \(\tilde{\mathcal{P}}_{\mathrm{IP}}^{\mathrm{sr}}\) runs the following *RO simulation*: For each of these oracles it maintains a table indexed by the complete query such that repeated complete queries are answered from the table and do not update any bad list or invoke the SRS experiment. The following rules therefore apply only to fresh queries, and every fresh answer is recorded together with its associated partial transcript, if one exists. Such an association is made only when the query’s leading value was returned by a unique associated query at the preceding level, and outputs of \(\mathsf{H}_2^0\) form the base case. A query for which no such unique association exists is answered uniformly, and its leading value is added to the corresponding bad list.

- When \(\mathcal{A}\) makes a query \(\mu \Vert \mathsf{com} \Vert \mathbf{c}_1 \Vert \ldots \Vert \mathbf{c}_{\tau-1} \Vert \mathbf{c}_{\mathsf{mult}} \Vert \mathsf{iv}^{\mathsf{pre}}\) to \(\mathsf{H}_2^1\),
    1. \(\tilde{\mathcal{P}}_{\mathrm{IP}}^{\mathrm{sr}}\) checks if \(\mu\) was previously returned to \(\mathcal{A}\) as a response to a query to \(\mathsf{H}_2^0\); if not, \(\tilde{\mathcal{P}}_{\mathrm{IP}}^{\mathrm{sr}}\) returns a randomly sampled \(\mathsf{chall}_1\) to \(\mathcal{A}\) and puts \(\mu\) on the bad list.
    2. Otherwise, \(\tilde{\mathcal{P}}_{\mathrm{IP}}^{\mathrm{sr}}\) recovers the \(\mathsf{pk}\) and \(\mathsf{msg}\) that were queried to \(\mathsf{H}_2^0\) to create an instance \(\mathbb{x}\), and outputs \((\mathbb{x}, (\alpha_1), (\mathsf{st}_1))\) to \(\mathsf{Exp}_{\mathrm{IP}}^{\mathrm{sr}}\), where \(\alpha_1 = \mu \Vert \mathsf{com} \Vert \mathbf{c}_1 \Vert \ldots \Vert \mathbf{c}_{\tau-1} \Vert \mathbf{c}_{\mathsf{mult}} \Vert \mathsf{iv}^{\mathsf{pre}}\) and \(\mathsf{st}_1 = \mu\) serves as salt. It receives \(\rho_1\) from \(\mathsf{Exp}_{\mathrm{IP}}^{\mathrm{sr}}\) and passes \(\mathsf{chall}_1 = \rho_1\) to \(\mathcal{A}\) as the response from \(\mathsf{H}_2^1\).
- When \(\mathcal{A}\) makes a query \(\mathsf{chall}_1 \Vert \widetilde{\mathbf{u}} \Vert \mathbf{D} \Vert \mathbf{d}\) to \(\mathsf{H}_2^2\),
    1. \(\tilde{\mathcal{P}}_{\mathrm{IP}}^{\mathrm{sr}}\) checks if \(\mathsf{chall}_1\) was previously returned to \(\mathcal{A}\) as a response from \(\mathsf{H}_2^1\); if not, \(\tilde{\mathcal{P}}_{\mathrm{IP}}^{\mathrm{sr}}\) returns a randomly sampled \(\mathsf{chall}_2\) to \(\mathcal{A}\) and puts \(\mathsf{chall}_1\) on the bad list.
    2. Otherwise, \(\tilde{\mathcal{P}}_{\mathrm{IP}}^{\mathrm{sr}}\) recovers the partial transcript \((\mathbb{x}, (\alpha_1), (\mathsf{st}_1))\) that received \(\rho_1 = \mathsf{chall}_1\) as response, and it outputs \((\mathbb{x}, (\alpha_1, \alpha_2), (\mathsf{st}_1, \mathsf{st}_2))\) to \(\mathsf{Exp}_{\mathrm{IP}}^{\mathrm{sr}}\), where \(\alpha_2 = \widetilde{\mathbf{u}} \Vert \mathbf{D} \Vert \mathbf{d}\) and \(\mathsf{st}_2 = \mathsf{chall}_1\) serves as salt. It receives \(\rho_2\) from \(\mathsf{Exp}_{\mathrm{IP}}^{\mathrm{sr}}\) and returns \(\mathsf{chall}_2 = \rho_2\) to \(\mathcal{A}\) as the response from \(\mathsf{H}_2^2\).
- When \(\mathcal{A}\) makes a query \(\mathsf{chall}_2 \Vert \tilde{a}_0 \Vert \ldots \Vert \tilde{a}_{d_{\mathsf{zk}}-1} \Vert \mathsf{ctr}\) to \(\mathsf{H}_2^3\),
    1. \(\tilde{\mathcal{P}}_{\mathrm{IP}}^{\mathrm{sr}}\) checks if \(\mathsf{chall}_2\) was previously returned to \(\mathcal{A}\) as a response from \(\mathsf{H}_2^2\); if not, \(\tilde{\mathcal{P}}_{\mathrm{IP}}^{\mathrm{sr}}\) returns a randomly sampled \(\mathsf{chall}_3\) to \(\mathcal{A}\) and puts \(\mathsf{chall}_2\) on the bad list.
    2. Otherwise, \(\tilde{\mathcal{P}}_{\mathrm{IP}}^{\mathrm{sr}}\) recovers the partial transcript \((\mathbb{x}, (\alpha_1, \alpha_2), (\mathsf{st}_1, \mathsf{st}_2))\) that received \(\rho_2 = \mathsf{chall}_2\) as response, and it outputs \
    \((\mathbb{x}, (\alpha_1, \alpha_2, \alpha_3), (\mathsf{st}_1, \mathsf{st}_2, \mathsf{st}_3))\), where \(\alpha_3 = \tilde{a}_0 \Vert \ldots \Vert \tilde{a}_{d_{\mathsf{zk}}-1}\) and \(\mathsf{st}_3 = (\mathsf{chall}_2, \mathsf{ctr})\). It receives \(\rho_3 \in \{0,1\}^{\lambda}\) from \(\mathsf{Exp}_{\mathrm{IP}}^{\mathrm{sr}}\) returns \(\mathsf{chall}_3 = \rho_3\) to \(\mathcal{A}\) as the response from \(\mathsf{H}_2^3\).

At the end of the EUF-KO game, \(\mathcal{A}\) terminates with \(\mathsf{msg}, \sigma = ((\mathbf{c}_i)_{i \in [1..\tau)}, \mathbf{c}_{\mathsf{mult}}, \widetilde{\mathbf{u}}, \mathbf{d}, \tilde{a}_1, \ldots, \tilde{a}_{d_{\mathsf{zk}}-1}, \mathsf{decom}_I, \mathsf{chall}_3, \mathsf{iv}^{\mathsf{pre}}, \mathsf{ctr})\). \(\tilde{\mathcal{P}}_{\mathrm{IP}}^{\mathrm{sr}}\), upon receiving this, runs \(\mathsf{FAEST}.\mathsf{Verify}(\mathsf{msg}, \mathsf{pk}, \sigma; \mathtt{param}, \mathtt{param}_{\mathsf{OWF}})\) to check if the signature \(\sigma\) is valid. As \(\mathsf{FAEST}.\mathsf{Verify}\) interacts again with the random oracles \(\mathsf{H}_0, \mathsf{H}_1, \mathsf{H}_2^0, \mathsf{H}_2^1, \mathsf{H}_2^2, \mathsf{H}_2^3, \mathsf{H}_3, \mathsf{H}_4\) the algorithm \(\tilde{\mathcal{P}}_{\mathrm{IP}}^{\mathrm{sr}}\) will, as before, forward queries to \(\mathsf{H}_0, \mathsf{H}_1, \mathsf{H}_2^0, \mathsf{H}_3, \mathsf{H}_4\) to the random oracles that it has access to. For queries to \(\mathsf{H}_2^1, \mathsf{H}_2^2, \mathsf{H}_2^3\) it does the following, applying the same table rule as above.

- When \(\mathsf{Verify}\) makes the query \(\mu \Vert \mathsf{com} \Vert \mathbf{c}_1 \Vert \ldots \Vert \mathbf{c}_{\tau-1} \Vert \mathbf{c}_{\mathsf{mult}} \Vert \mathsf{iv}^{\mathsf{pre}}\) to \(\mathsf{H}_2^1\), \(\tilde{\mathcal{P}}_{\mathrm{IP}}^{\mathrm{sr}}\) checks if \(\mu\) was put on the bad list during *RO simulation*. If yes, then \(\tilde{\mathcal{P}}_{\mathrm{IP}}^{\mathrm{sr}}\) aborts. Otherwise it outputs

<!-- PDF page 107 -->

\((\mathbb{x}, (\alpha_1), (\mathsf{st}_1))\) to \(\mathsf{Exp}_{\mathrm{IP}}^{\mathrm{sr}}\), where \(\alpha_1 = \mu \Vert \mathsf{com} \Vert \mathbf{c}_1 \Vert \ldots \Vert \mathbf{c}_{\tau-1} \Vert \mathbf{c}_{\mathsf{mult}} \Vert \mathsf{iv}^{\mathsf{pre}}\) and \(\mathsf{st}_1 = \mu\) serves as salt. It receives \(\rho_1\) from \(\mathsf{Exp}_{\mathrm{IP}}^{\mathrm{sr}}\) and passes \(\mathsf{chall}_1 = \rho_1\) to \(\mathsf{Verify}\) as the response from \(\mathsf{H}_2^1\).

- When \(\mathsf{Verify}\) makes the query \(\mathsf{chall}_1 \Vert \widetilde{\mathbf{u}} \Vert \mathbf{D} \Vert \mathbf{d}\) to \(\mathsf{H}_2^2\), \(\tilde{\mathcal{P}}_{\mathrm{IP}}^{\mathrm{sr}}\) checks if \(\mathsf{chall}_1\) was put on the bad list during *RO simulation*. If yes, then \(\tilde{\mathcal{P}}_{\mathrm{IP}}^{\mathrm{sr}}\) aborts. Otherwise it outputs \((\mathbb{x}, (\alpha_1, \alpha_2), (\mathsf{st}_1, \mathsf{st}_2))\) to \(\mathsf{Exp}_{\mathrm{IP}}^{\mathrm{sr}}\), where \(\alpha_2 = \widetilde{\mathbf{u}} \Vert \mathbf{D} \Vert \mathbf{d}\) and \(\mathsf{st}_2 = \mathsf{chall}_1\) serves as salt. \
It receives \(\rho_2\) from \(\mathsf{Exp}_{\mathrm{IP}}^{\mathrm{sr}}\) and returns \(\mathsf{chall}_2 = \rho_2\) to \(\mathsf{Verify}\) as the response from \(\mathsf{H}_2^2\).
- When \(\mathsf{Verify}\) makes the query \(\mathsf{chall}_2 \Vert \tilde{a}_0 \Vert \ldots \Vert \tilde{a}_{d_{\mathsf{zk}}-1} \Vert \mathsf{ctr}\) to \(\mathsf{H}_2^3\), \(\tilde{\mathcal{P}}_{\mathrm{IP}}^{\mathrm{sr}}\) checks if \(\mathsf{chall}_2\) was put on the bad list during *RO simulation*. If yes, then \(\tilde{\mathcal{P}}_{\mathrm{IP}}^{\mathrm{sr}}\) aborts. Otherwise it outputs \((\mathbb{x}, (\alpha_1, \alpha_2, \alpha_3), (\mathsf{st}_1, \mathsf{st}_2, \mathsf{st}_3))\), where \(\alpha_3 = \tilde{a}_0 \Vert \ldots \Vert \tilde{a}_{d_{\mathsf{zk}}-1}\) and \(\mathsf{st}_3 = (\mathsf{chall}_2, \mathsf{ctr})\). It receives \(\rho_3 \in \{0,1\}^{\lambda}\) from \(\mathsf{Exp}_{\mathrm{IP}}^{\mathrm{sr}}\) returns \(\mathsf{chall}_3 = \rho_3\) to \(\mathsf{Verify}\) as the response from \(\mathsf{H}_2^3\).

By construction, the outputs of the simulated ROs during \(\mathsf{Verify}\) are consistent with those of the simulated ROs during the EUF-KO game with \(\mathcal{A}\).

If \(\mathsf{FAEST}.\mathsf{Verify}\) rejects the signature, then \(\tilde{\mathcal{P}}_{\mathrm{IP}}^{\mathrm{sr}}\) aborts. Else, define \(\alpha_1 = (\mu \Vert \mathsf{com} \Vert \mathbf{c}_1 \Vert \ldots \ldots \Vert \mathbf{c}_{\tau-1} \Vert \mathbf{c}_{\mathsf{mult}} \Vert \mathsf{iv}^{\mathsf{pre}})\), \(\alpha_2 = (\widetilde{\mathbf{u}} \Vert \mathbf{D} \Vert \mathbf{d})\), \(\alpha_3 = (\tilde{a}_0 \Vert \ldots \Vert \tilde{a}_{d_{\mathsf{zk}}-1})\) and \(\alpha_4 = (\mathsf{decom}_I)\). Then exit the while loop in \(\mathsf{Exp}_{\mathrm{IP}}^{\mathrm{sr}}\) and output \((\mathsf{pk}, (\alpha_1, \alpha_2, \alpha_3, \alpha_4), (\mu, \mathsf{chall}_1, \mathsf{chall}_2 \Vert \mathsf{ctr}, \emptyset))\) to the experiment.

Note that the outputs of the ROs \(\mathsf{H}_2^1, \mathsf{H}_2^2, \mathsf{H}_2^3\) which \(\tilde{\mathcal{P}}_{\mathrm{IP}}^{\mathrm{sr}}\) simulates towards \(\mathcal{A}\) are identically distributed to those of the outputs of the random oracles in the EUF-KO game. This follows from Definition 10.33, which replaces the random oracles with outputs of randomness functions (that map each input to a uniformly random output, just like a random oracle) and because RO outputs are chosen uniformly at random in the bad list case as well. Thus, running \(\mathcal{A}\) inside \(\tilde{\mathcal{P}}_{\mathrm{IP}}^{\mathrm{sr}}\) does not change the probability of \(\mathcal{A}\) outputting a valid forgery when compared with the EUF-KO security experiment (for any choice of \(\mathsf{pk}\)) . Also, note that \(\tilde{\mathcal{P}}_{\mathrm{IP}}^{\mathrm{sr}}\) never aborts during the interaction with \(\mathcal{A}\) that creates the forgery but potentially after obtaining the forgery attempt from \(\mathcal{A}\).

Assume that \(\tilde{\mathcal{P}}_{\mathrm{IP}}^{\mathrm{sr}}\) outputs a value to the experiment \(\mathsf{Exp}_{\mathrm{IP}}^{\mathrm{sr}}\) without aborting. By construction, \(\mathsf{Verify}\) must have accepted the signature generated by \(\mathcal{A}\). \(\mathcal{V}_{\mathrm{IP}}\) runs the same algorithms to verify the messages as \(\mathsf{FAEST}.\mathsf{Verify}\) and equally checks that the same \(w_{\mathsf{grind}}\) bits of \(\mathsf{chall}_3\) are 0. It also uses the exact same random challenges as \(\mathsf{Verify}\) due to the simulation of the RO responses by \(\tilde{\mathcal{P}}_{\mathrm{IP}}^{\mathrm{sr}}\) during \(\mathsf{Verify}\).

The differences in verification between both algorithms are the following:

\(\mathcal{V}_{\mathrm{IP}}\) compares the output \(\widehat{a}_0\) of \(\mathsf{OWFVerify}\) with the \(\tilde{a}_0\) contained in the input message \(\alpha_3\). It also compares the output \(\widetilde{\mathsf{com}}\) of \(\mathsf{VOLEReconstruct}\) with the value \(\mathsf{com}\) contained in the input \(\alpha_1\); while

\(\mathsf{Verify}\) hashes the output \(\tilde{a}_0\) of \(\mathsf{OWFVerify}\) (and other messages) using \(\mathsf{H}_2^3\) to generate \(\mathsf{chall}'_3\), which it compares with \(\mathsf{chall}_3\). It also hashes the output \(\mathsf{com}\) of \(\mathsf{VOLEReconstruct}\) using \(\mathsf{H}_2^1\) to generate \(\mathsf{chall}_1\).

All the inputs \(\mathbf{d}, \mathbf{Q}, (\overline{\mathbf{q}}_m)_{m \in [0..d_{\mathsf{zk}}-1)}, \mathsf{pk}, \mathsf{chall}_2, \varDelta, \tilde{a}_1, \ldots, \tilde{a}_{d_{\mathsf{zk}}-1}; \mathtt{param}, \mathtt{param}_{\mathsf{OWF}}\) to \(\mathsf{OWFVerify}\) are identical in \(\mathsf{Verify}, \mathcal{V}_{\mathrm{IP}}\) as both use the same challenges. Since \(\mathsf{Verify}\) accepts, we have that the value \(\tilde{a}_0\) which \(\tilde{\mathcal{P}}_{\mathrm{IP}}^{\mathrm{sr}}\) generates from \(\mathsf{OWFVerify}\) (using the challenges \(\mathsf{chall}_2\) and \(\varDelta\) deterministically and injectively computed from \(\mathsf{chall}_3\)) and outputs to the experiment \(\mathsf{Exp}_{\mathrm{IP}}^{\mathrm{sr}}\) is identical to the RO input to \(\mathsf{H}_2^3\) that \(\mathsf{Verify}\) makes to generate \(\mathsf{chall}'_3 = \mathsf{chall}_3\). As \(\mathcal{V}_{\mathrm{IP}}\) uses the same challenges as \(\mathsf{Verify}\), the output \(\widehat{a}_0\) of \(\mathsf{OWFVerify}\) in \(\mathcal{V}_{\mathrm{IP}}\) must therefore be identical to the \(\tilde{a}_0\) it obtained as input. A similar argument can be made for \(\widetilde{\mathsf{com}}\): there, all inputs except \(\mathsf{chall}_3\) to \(\mathsf{VOLEReconstruct}\) are fixed.

As the signature verifies, \(\mathsf{Verify}\) used the challenge \(\mathsf{chall}_3\) for verification, which made it output \(\mathsf{com}\) that is placed in \(\alpha_1\). But since \(\mathcal{V}_{\mathrm{IP}}\) uses the same inputs to \(\mathsf{VOLEReconstruct}\), its output \(\widetilde{\mathsf{com}}\) will be identical to \(\mathsf{com}\). We conclude that, if \(\tilde{\mathcal{P}}_{\mathrm{IP}}^{\mathrm{sr}}\) does not abort the

<!-- PDF page 108 -->

experiment, then, unless \(\mathsf{pk} \in \mathcal{L}_{\mathcal{R}}\), it will win the experiment with \(\mathcal{V}_{\mathrm{IP}}\) due to consistency of RO simulation with the outputs of the random functions of the SRS experiment.

\(\tilde{\mathcal{P}}_{\mathrm{IP}}^{\mathrm{sr}}\) aborts the experiment if it previously marked an input to a RO as bad during the simulation of ROs towards \(\mathcal{A}\), or if \(\mathsf{Verify}\) aborts. Aborting in the latter case does not decrease the success probability of \(\tilde{\mathcal{P}}_{\mathrm{IP}}^{\mathrm{sr}}\) so we only analyze the former. We invoke Proposition 10.35: if the leading value \(\mu\) of an input query \(x = \mu \Vert \mathsf{com} \Vert \mathbf{c}_1 \Vert \ldots \Vert \mathbf{c}_{\tau-1} \Vert \mathbf{c}_{\mathsf{mult}} \Vert \mathsf{iv}^{\mathsf{pre}}\) to \(\mathsf{H}_2^1\) was added to the bad list, then \(\mu\) was not output by \(\mathsf{H}_2^0\) before (the same argument follows identically for \(\mathsf{H}_2^2, \mathsf{H}_2^3\)). If \(\tilde{\mathcal{P}}_{\mathrm{IP}}^{\mathrm{sr}}\) aborts due to the bad list event for \(\mathsf{H}_2^1\) during \(\mathsf{Verify}\), then \(\mathcal{A}\) must have output a forgery tuple \(\mathsf{msg}, \sigma\) (for a predefined \(\mathsf{pk}\)) such that \(\mathsf{H}_2^0(\mathsf{pk} \Vert \mathsf{msg}) = \mu\) and where \(x = \mu \Vert \ldots\) was queried to \(\mathsf{H}_2^1\) before \(\mathsf{pk} \Vert \mathsf{msg}\) was queried to \(\mathsf{H}_2^0\) (if it was not queried by \(\mathcal{A}\) during the EUF-KO game it will be queried by \(\mathsf{Verify}\)). Let \(Q_{\mathsf{FS}} := Q_{2,0} + Q_{2,1} + Q_{2,2} + Q_{2,3} + 4\), where the additional 4 count the queries that may be made during \(\mathsf{Verify}\). Then, by modeling \(\mathsf{H}_2^0, \ldots, \mathsf{H}_2^3\) as the random oracles in Proposition 10.35, the abort probability due to the bad-list event is at most \(Q_{\mathsf{FS}}^2/(2 \cdot 2^{2\lambda})\). In addition, recovery of a partial transcript can be ambiguous if two distinct fresh chained queries at one level return the same intermediate response, so the same union-bound calculation bounds this event by \(Q_{\mathsf{FS}}(Q_{\mathsf{FS}} - 1)/(2 \cdot 2^{2\lambda})\). Their sum is at most \(Q_{\mathsf{FS}}^2/2^{2\lambda}\), as claimed.

By assumption, the probability that \(\mathsf{pk} \notin \mathcal{L}_{\mathcal{R}}\) and \(\mathcal{A}\) outputs a valid forgery for a uniformly random \(\mathsf{pk}\) is exactly \(p\). Thus, the probability that \(\tilde{\mathcal{P}}_{\mathrm{IP}}^{\mathrm{sr}}\) wins the SRS experiment is at least

\[
p - (Q_{2,0} + Q_{2,1} + Q_{2,2} + Q_{2,3} + 4)^2/2^{2\lambda}
\]

which concludes the proof. \(\square\)

Note that the constructed \(\tilde{\mathcal{P}}_{\mathrm{IP}}^{\mathrm{sr}}\) runs \(\mathcal{A}\) once and forwards requests to random oracles. In particular, if \(\mathcal{A}\) is a PPT algorithm, then so is \(\tilde{\mathcal{P}}_{\mathrm{IP}}^{\mathrm{sr}}\).

**10.9.3 From SRS IP to SRS IOP** We now define a simplified notion of an IOP (following [BBD<sup>+</sup>23]), and will present a version of \(\mathcal{V}_{\mathrm{IP}}\) that works as an IOP by idealizing the BAVC. We then show a reduction from SRS IP to SRS IOP.

**Definition 10.37 (Interactive Oracle Proof (IOP)).** A (public-coin) *interactive oracle proof* (IOP) [BCS16, RRR16] for NP-relation \(\mathcal{R}\) in the random oracle model is a pair of PPT ITMs \(\varPi = (\mathcal{P}, \mathcal{V})\), which are defined as follows: The *prover* \(\mathcal{P}\) throughout the protocol sends strings \(\overline{m}_i = (m_i, g_i)\) in each round, where \(m_i \in \{0,1\}^*\) is called *message* and \(g_i \in \{0,1\}^*\) is called *oracle*. The *verifier* \(\mathcal{V}\) learns \(m_i\) in round \(i\), but not \(g_i\). It sends random challenges \(\rho_i \in \mathcal{C}_i\) in round \(i\) in response. In a final round, the receiver learns all \(g_i\) and outputs \(b = \mathcal{V}_{\mathrm{IOP}}(\mathbb{x}, ((m_1, \ldots, m_{\mathsf{k}}), (g_1, \ldots, g_{\mathsf{k}}), (\rho_1, \ldots, \rho_{\mathsf{k}-1})))\).

Definition 10.37 can easily be reconciled with state-restoration soundness. Namely, for any IOP protocol we simply let the message \(\alpha_i\) be defined as \(\alpha_i := (m_i, g_i)\). Then the resulting construction is still an IOP, as the state-restoration verifier, as defined in the state-restoration soundness error Definition 10.34, is only ever called after all messages \(\alpha_1, \ldots, \alpha_{\mathsf{k}}\) (and the salts \(\mathsf{st}_1, \ldots, \mathsf{st}_{\mathsf{k}}\)) have been fixed in the experiment. This fulfills the requirements from Definition 10.37.

We now rewrite \(\mathcal{V}_{\mathrm{IP}}\) as an IOP which we call \(\mathcal{V}_{\mathrm{IOP}}\). We write \(\mathsf{AdvSRSIOP}_{\mathcal{A}}^{\mathcal{V}_{\mathrm{IOP}}}\) for the advantage of an adversary \(\mathcal{A}\) against state restoration soundness of the IOP with verifier \(\mathcal{V}_{\mathrm{IOP}}\). The algorithm is defined in Figure 10.4.

The main difference to \(\mathcal{V}_{\mathrm{IP}}\) is that the commitment \(\mathsf{com}\) contained in \(\alpha_1\) is now replaced by the IOP oracle string \(g_1\) that contains all \((\varDelta, (\mathbf{Q}, \overline{\mathbf{q}}_1, \ldots, \overline{\mathbf{q}}_{n_{\mathsf{mask}}-1}))\) pairs corresponding to the committed inputs as supposedly generated by \(\mathsf{VOLECommit}\).

<!-- PDF page 109 -->

\[
\mathcal{V}_{\mathrm{IOP}}(\mathbb{x}, (\alpha_1, \ldots, \alpha_4), (\rho_1, \ldots, \rho_4))
\]

1. **Parse the input and check grinding.**
    - Write \(\mathbb{x} = (\mathsf{pk}, \mathtt{param}, \mathtt{param}_{\mathsf{OWF}})\), \(\alpha_1 = (g_1)\), \
    \(\alpha_2 = (\widetilde{\mathbf{u}} \Vert \mathbf{D} \Vert \mathbf{d})\), \(\alpha_3 = (\tilde{a}_0 \Vert \ldots \Vert \tilde{a}_{d_{\mathsf{zk}}-1})\).
    - Set \(\mathsf{chall}_1 := \rho_1, \mathsf{chall}_2 := \rho_2, \mathsf{chall}_3 := \rho_3\).
    - Check \(w_{\mathsf{grind}}\) trailing bits of \(\mathsf{chall}_3\). If they are not all zero, return false.
2. **Reconstruct the VOLE Commitments from IOP Oracle.**
    - Call \((\mathbf{Q}, (\overline{\mathbf{q}}_m)_{m \in [0..n_{\mathsf{mask}})}, \varDelta) \leftarrow \mathsf{VOLEIOPReconstruct}(g_1, \mathsf{chall}_3; \mathtt{param})\).
    - If \(\mathsf{VOLEIOPReconstruct}\) outputs \(\perp\) return false.
3. **Hash the VOLE Tags.**
    - Set \(\mathbf{Q}_0^{\mathsf{h}} := (\mathbf{Q}[0], \ldots, \mathbf{Q}[\ell-1], \bar{\mathbf{q}}_0, \ldots, \bar{\mathbf{q}}_{d_{\mathsf{zk}}-2})\) and \(\mathbf{Q}_1^{\mathsf{h}} := (\bar{\mathbf{q}}_{d_{\mathsf{zk}}-1}, \bar{\mathbf{q}}_{d_{\mathsf{zk}}}, \bar{\mathbf{q}}_{d_{\mathsf{zk}}+1}, \bar{\mathbf{q}}_{d_{\mathsf{zk}}+2})\).
    - Compute \(\widetilde{\mathbf{Q}} := \mathsf{VOLEHash}(\mathsf{chall}_1, (\mathbf{Q}_0^{\mathsf{h}}, \mathbf{Q}_1^{\mathsf{h}})) \in \mathbb{F}_{2^\lambda}^4\)

    If \(\mathbf{D} \neq \widetilde{\mathbf{Q}} + \varDelta \cdot \widetilde{\mathbf{u}}\) then return false.
4. **Verify the QuickSilver (or AES) Proof.** \
    Compute

    \[
    \widehat{a}_0 \leftarrow \mathsf{ZK}.\mathsf{OWFVerify}(\mathbf{d}, \mathbf{Q}, (\bar{\mathbf{q}}_j)_{j \in [0..d_{\mathsf{zk}}-1)}, \mathsf{pk}, \mathsf{chall}_2, \varDelta, \tilde{a}_1, \ldots, \tilde{a}_{d_{\mathsf{zk}}-1}; \mathtt{param}, \mathtt{param}_{\mathsf{OWF}}).
    \]

5. **Check Consistency.** \
    If \(\widehat{a}_0 = \tilde{a}_0\) return true, otherwise false.

**Figure 10.4:** The FAEST IOP verifier.

Therefore, no opening \(\mathsf{decom}_I\) for the commitments must be sent in \(\alpha_4\), and \(\mathsf{iv}^{\mathsf{pre}}\) and \(\mu\) must also not be used. As the extractor Lemma 10.19, that we will later use to generate \(g_1\), already applies all \(\mathbf{c}_i\) and \(\mathbf{c}_{\mathsf{mult}}\), these must also not be included. Moreover, this also means that we use a new algorithm that reconstructs the VOLEs from the oracle string \(g_1\) instead of the commitment and openings. We call this algorithm \(\mathsf{VOLEIOPReconstruct}\) and it is defined in Figure 10.5.

\(\mathsf{VOLEIOPReconstruct}(g_1, \mathsf{chall}_3; \mathtt{param})\)

Input: \(g_1 \in (\mathbb{K}^{\ell+n_{\mathsf{mask}}} \cup \{\perp\})^{\mathcal{D}_{\varDelta}}, \mathsf{chall}_3 \in \{0,1\}^{\lambda}\)

Output: \(\mathbf{Q} \in \mathbb{F}_{2^\lambda}^{\ell}, (\bar{\mathbf{q}}_m)_{m \in [0..n_{\mathsf{mask}})} \in \mathbb{F}_{2^\lambda}^{n_{\mathsf{mask}}}, \varDelta \in \mathbb{F}_{2^\lambda}\)

1 : \(I = (\varDelta_0, \ldots, \varDelta_{\tau-1}) \leftarrow \mathsf{DecodeAllChall}_{\mathsf{3}}(\mathsf{chall}_3; \mathtt{param})\) \
2 : **if** \(I = \perp\) **then** **return** \(\perp\) \
3 : **else do** \
4 : &emsp;Set \(\varDelta' := \mathsf{BitDec}(\varDelta_0, d_0) \Vert \cdots \Vert \mathsf{BitDec}(\varDelta_{\tau-1}, d_{\tau-1})\) \
5 : &emsp;Compute \(\varDelta := \mathsf{ToField}(\mathbf{W}_{\mathrm{crt}} \cdot \varDelta', \lambda)\) \
6 : &emsp;**if** \(g_1(\varDelta) = \perp\) **then return** \(\perp\) \
7 : &emsp;Write \((\mathbf{Q}, \overline{\mathbf{q}}_0, \ldots, \overline{\mathbf{q}}_{n_{\mathsf{mask}}-1}) := g_1(\varDelta)\) \
8 : &emsp;**return** \((\mathbf{Q}, \overline{\mathbf{q}}_0, \ldots, \overline{\mathbf{q}}_{n_{\mathsf{mask}}-1}, \varDelta)\)

**Fig. 10.5:** VOLE reconstruction for the \(\mathsf{FAEST}\) IOP.

\(\mathsf{VOLEIOPReconstruct}\) differs from \(\mathsf{VOLEReconstruct}\) as follows: Based on the BAVC commitment, the original algorithm uses \(\mathsf{BAVC}.\mathsf{Reconstruct}\) to obtain the \(\mathsf{sd}_{i,j}\), except for those at the unopened positions defined in \(\varDelta_0, \ldots, \varDelta_{\tau-1}\), and uses these, together with \(\mathsf{ConvertToVOLE}\), to compute the matrix \(\mathbf{Q}\). This is an algorithm that can fail.

In comparison, \(\mathsf{VOLEIOPReconstruct}\) simply takes \(\mathbf{S}\) as input and extracts \(\mathbf{Q}, \overline{\mathbf{q}}_m\). In addition, it also computes \(\varDelta\) from \(\mathsf{chall}_3\). Therefore, \(\mathsf{VOLEIOPReconstruct}\) will succeed in computing \(\mathbf{Q}\) as long as \(g_1(\varDelta) \neq \perp\).

<!-- PDF page 110 -->

**Lemma 10.38.** Let \(\mathcal{R}\) be the relation such that \((\mathbb{x}, \mathbb{w}) \in \mathcal{R}\) if \(\mathbb{x}\) is a public key and \(\mathbb{w}\) the corresponding signing key for the FAEST signature scheme (with parameters \(\mathtt{param}, \mathtt{param}_{\mathsf{OWF}}, \mathtt{param}_{\mathsf{VOLE}}\) which will be left implicit). Let \(\mathcal{A}\) be an algorithm with access to random oracles \(\mathsf{H}_0, \mathsf{H}_1, \mathsf{H}_4\) which wins the SRS soundness game defined in Definition 10.34 for \(\mathcal{R}\) against \(\mathcal{V}_{\mathrm{IP}}\) with probability at least \(p = \epsilon^{\mathrm{sr}}_{(\mathcal{A}, \mathcal{V}_{\mathrm{IP}})}((s_i)_{i \in [4]}, t)\) and makes at most \(t\) moves. Let \(Q_C\) bound the number of distinct complete first messages submitted by \(\mathcal{A}\), including the one in its final output. Suppose the composed execution of \(\mathcal{A}\) and the complete final reconstruction makes at most \(Q_0\) queries to the random oracle \(\mathsf{H}_0\) and \(Q_1\) to the random oracle \(\mathsf{H}_1\).

Then there exists a 4-round probabilistic algorithm \(\tilde{\mathcal{P}}_{\mathrm{IOP}}\) that wins the state-restoration game in Definition 10.34 with probability at least

\[
\mathsf{AdvSRSIOP}^{\mathcal{V}_{\mathrm{IOP}}}_{\tilde{\mathcal{P}}_{\mathrm{IOP}}} \ge p - \big( \frac{(Q_1 + Q_C)^2}{2^{2\lambda}} + \frac{\tau(Q_0 + Q_C)}{2^{\lambda}} \big)
\]

against \(\mathcal{V}_{\mathrm{IOP}}\). For \(\mathsf{FAEST\text{-}EM}\) , the success probability is

\[
\mathsf{AdvSRSIOP}^{\mathcal{V}_{\mathrm{IOP}}}_{\tilde{\mathcal{P}}_{\mathrm{IOP}}} \ge p - \Big( \frac{(Q_1 + Q_C)^2}{2^{2\lambda}} + Q_C \max_{t} \mathsf{AdvInj}^{\mathsf{PRG}_{2\lambda}}_{\mathcal{B}_t}[L] \Big)
\]

using the extractor from 10.19. Moreover, \(\tilde{\mathcal{P}}_{\mathrm{IOP}}\) makes \(t + 1\) moves.

Note that we do not require \(\tilde{\mathcal{P}}_{\mathrm{IOP}}\) to be polynomial-time and in fact it won’t be. This is however not a problem, since \(\mathbb{x}\) is not a valid instance anyways so the reduction cannot trivially win the security game by finding a witness.

*Proof of Lemma 10.38.* We now construct the algorithm \(\tilde{\mathcal{P}}_{\mathrm{IOP}}\) and prove its success probability. The intuitive idea is that \(\tilde{\mathcal{P}}_{\mathrm{IOP}}\) will forward most of the messages from \(\mathcal{A}\) directly to the experiment, with the difference that it will extract all inputs from the BAVC \(\mathsf{com}\) and convert them into an oracle string.

Let \(\mathcal{A}\) be the algorithm described in the statement, then \(\tilde{\mathcal{P}}_{\mathrm{IOP}}\) works as follows: It runs an instance of \(\mathcal{A}\) towards which it simulates the SRS IP experiment as defined in Figure 10.2. \(\tilde{\mathcal{P}}_{\mathrm{IOP}}\) itself runs within an analogous SRS IOP experiment.

- For the hash function \(\mathsf{H}_0\), \(\tilde{\mathcal{P}}_{\mathrm{IOP}}\) simulates a random oracle using lazy sampling and records all query-response pairs on the list \(\mathcal{L}_0 := (x_i, \mathsf{H}(x_i))\). Similarly, responses for queries to \(\mathsf{H}_1\) will be simulated with lazy sampling and stored on \(\mathcal{L}_1\) by \(\tilde{\mathcal{P}}_{\mathrm{IOP}}\). \(\tilde{\mathcal{P}}_{\mathrm{IOP}}\) also simulates \(\mathsf{H}_4\) using lazy sampling.
- Whenever \(\mathcal{A}\) outputs \((\mathbb{x}, (\alpha_1), (\mathsf{st}'_1))\), with \(\alpha_1 := (\mu, \mathsf{com}, \mathbf{c}_1, \ldots, \mathbf{c}_{\tau-1}, \mathbf{c}_{\mathsf{mult}}, \mathsf{iv}^{\mathsf{pre}})\), \(\tilde{\mathcal{P}}_{\mathrm{IOP}}\) runs the extractor algorithm \(\mathsf{Ext}(\mathcal{L}_0, \mathcal{L}_1, \mathsf{com}, \mathbf{c}_1, \ldots, \mathbf{c}_{\tau-1}, \mathbf{c}_{\mathsf{mult}}, \mathsf{iv}^{\mathsf{pre}}, \mu)\) from Lemma 10.19 to obtain \(\mathbf{S}\). This is done only on the first occurrence of the complete message \(\alpha_1\). If \(\mathbf{S} = \perp\), set \(\mathbf{S} := \emptyset\), and define

    \[
    g_1(\varDelta) := \begin{cases} \mathbf{q}, & (\varDelta, \mathbf{q}) \in \mathbf{S}, \\ \perp, & \text{otherwise.} \end{cases}
    \]

    Store the pair \((\alpha_1, g_1)\) and reuse the same \(g_1\) whenever \(\alpha_1\) occurs again.of the same complete first message. It then sets \(m_1 := (g_1)\), \(\mathsf{st}_1 := \mathsf{st}'_1 \Vert \alpha_1\) and outputs \((\mathbb{x}, (m_1), (\mathsf{st}_1))\) to the IOP SRS experiment and returns to \(\mathcal{A}\) what the experiment returns. The first salt size is increased by the fixed encoded length of \(\alpha_1\), which is permitted because state-restoration soundness is quantified over every salt-size vector.
- Whenever \(\mathcal{A}\) outputs \((\mathbb{x}, (\alpha_1, \alpha_2), (\mathsf{st}'_1, \mathsf{st}_2))\) we compute \(m_1, \mathsf{st}_1\) as above and output \((\mathbb{x}, (m_1, (\alpha_2 \Vert \emptyset)), (\mathsf{st}_1, \mathsf{st}_2))\) to the experiment and return to \(\mathcal{A}\) what the experiment returns.

<!-- PDF page 111 -->

- Similarly, whenever \(\mathcal{A}\) outputs \((\mathbb{x}, (\alpha_1, \alpha_2, \alpha_3), (\mathsf{st}'_1, \mathsf{st}_2, \mathsf{st}_3))\) we compute \(m_1, \mathsf{st}_1\) as above and output \((\mathbb{x}, (m_1, (\alpha_2 \Vert \emptyset), (\alpha_3 \Vert \emptyset)), (\mathsf{st}_1, \mathsf{st}_2, \mathsf{st}_3))\) to the experiment and return to \(\mathcal{A}\) what the experiment returns.
- Similarly, whenever \(\mathcal{A}\) outputs \((\mathbb{x}, (\alpha_1, \alpha_2, \alpha_3, \alpha_4), (\mathsf{st}'_1, \mathsf{st}_2, \mathsf{st}_3, \mathsf{st}_4))\) we compute \(m_1, \mathsf{st}_1\) as above and output \((\mathbb{x}, (m_1, (\alpha_2 \Vert \emptyset), (\alpha_3 \Vert \emptyset), (\alpha_4 \Vert \emptyset)), (\mathsf{st}_1, \mathsf{st}_2, \mathsf{st}_3, \mathsf{st}_4))\) to the experiment and return \(\emptyset\) to \(\mathcal{A}\).
- Whenever \(\mathcal{A}\) exits the loop and outputs \((\mathbb{x}, (\alpha_1, \alpha_2, \alpha_3, \alpha_4), (\mathsf{st}'_1, \mathsf{st}_2, \mathsf{st}_3, \mathsf{st}_4))\), \(\tilde{\mathcal{P}}_{\mathrm{IOP}}\) first computes \(g_1, m_1, \mathsf{st}_1\) as above. Then we first output \((\mathbb{x}, (m_1, (\alpha_2 \Vert \emptyset), (\alpha_3 \Vert \emptyset)), (\mathsf{st}_1, \mathsf{st}_2, \mathsf{st}_3))\) to the IOP SRS experiment to obtain \(\rho_3\). \
    Then, let \(\mathsf{chall}_3 := \rho_3\), write \(\alpha_4 = (\mathsf{decom}_I)\) and \(\alpha_1 := (\mu, \mathsf{com}, \mathbf{c}_1, \ldots, \mathbf{c}_{\tau-1}, \mathbf{c}_{\mathsf{mult}}, \mathsf{iv}^{\mathsf{pre}})\), and let \(\mathsf{iv} := \mathsf{H}_4(\mathsf{iv}^{\mathsf{pre}} \Vert \mu)\) (computed using the simulated \(\mathsf{H}_4\)). Additionally, compute

    \[
    \begin{aligned}
    \widehat{\mathsf{rec}} := \mathsf{FAEST}.\mathsf{VOLEReconstruct}(&\mathsf{chall}_3, \mathsf{decom}_I, \mathbf{c}_1, \ldots, \mathbf{c}_{\tau-1}, \\
    &\mathbf{c}_{\mathsf{mult}}, \mathsf{iv}; \mathtt{param}, \mathtt{param}_{\mathsf{VOLE}}).
    \end{aligned}
    \]

    If \(\widehat{\mathsf{rec}} \neq \perp\), parse \(\widehat{\mathsf{rec}} = (\widehat{\mathsf{com}}, \widehat{\mathbf{Q}}, (\widehat{\mathbf{q}}_m)_{m \in [0..n_{\mathsf{mask}})}, \widehat{\varDelta})\). If \(\widehat{\mathsf{com}} = \mathsf{com}\) and

    \[
    g_1(\widehat{\varDelta}) \neq (\widehat{\mathbf{Q}}, \widehat{\mathbf{q}}_0, \ldots, \widehat{\mathbf{q}}_{n_{\mathsf{mask}}-1}),
    \]

    then abort. In case no abort happens, exit the loop with the IOP SRS game and output \((\mathbb{x}, (m_1, (\alpha_2 \Vert \emptyset), (\alpha_3 \Vert \emptyset), (\alpha_4 \Vert \emptyset)), (\mathsf{st}_1, \mathsf{st}_2, \mathsf{st}_3, \mathsf{st}_4))\) to the experiment.

The distribution of \(\rho_i\) and random oracle responses that \(\mathcal{A}\) obtains from \(\tilde{\mathcal{P}}_{\mathrm{IOP}}\) is perfectly indistinguishable from those sent to \(\mathcal{A}\) in the original SRS IP experiment. This is achieved by making \(\alpha_1\) part of \(\mathsf{st}_1\) used to generate the random function response \(\rho_1\), which is necessary as an attacker might use different complete first messages as part of some attack strategy. Thus, the behaviour of \(\mathcal{A}\) towards \(\tilde{\mathcal{P}}_{\mathrm{IOP}}\) is perfectly indistinguishable from the behaviour it shows towards the regular experiment, in particular with regards to generating accepting transcripts.

On an accepted opening, the behaviour of \(\mathcal{V}_{\mathrm{IP}}\) and \(\mathcal{V}_{\mathrm{IOP}}\) differs only if the reconstructed response is not the value of the stored partial function \(g_1\) at \(\widehat{\varDelta}\). For each distinct complete first message, the associated partial function \(g_1\) was fixed when the extractor first ran, before its first challenge, and the same function is reused thereafter. If any accepted opening is inconsistent with the graph fixed for the corresponding first message, the reduction selects the corresponding indexed attempt in the multi-attempt game of Lemma 10.19; no additional union bound is needed. The probability of this event is at most \((Q_1 + Q_C)^2/2^{2\lambda} + \tau(Q_0 + Q_C)/2^{\lambda}\) for \(\mathsf{FAEST}\), and at most \((Q_1 + Q_C)^2/2^{2\lambda} + Q_C \max_t \mathsf{AdvInj}^{\mathsf{PRG}_{2\lambda}}_{\mathcal{B}_t}[L]\) for \(\mathsf{FAEST\text{-}EM}\). The reduction makes only one additional SRS move, to recover \(\rho_3\). \(\square\)

**10.9.4 FAEST IOP is RBR-sound.** Looking at the Chiesa–Yogev book [CY24];<sup>23</sup> round-by-round (knowledge) implies state-restoration (knowledge) soundness with a \(t + k\) multiplicative loss, where \(k\) is the round complexity of the proof system, and \(t\) is the “move budget” of the malicious state-restoration prover (we should think of \(t = O(2^\lambda)\) because it’s the number of times the malicious prover can restore the state of the verifier, i.e. query the hash function). See [CY24], Theorems 31.2.1 and 31.3.1.

To handle the QROM as well, we define an augmented notion of round-by-round soundness.

**Definition 10.39 (Round-by-round soundness, based on [CCH<sup>+</sup>18]).** For a IP \(\varPi\) for a language \(\mathcal{L}\), let \(\mathsf{RBRState}\) be a state function mapping an instance and a transcript prefix to a Boolean value, with the following properties. For \(\mathsf{inst} \notin \mathcal{L}\),

<sup>23</sup>`https://github.com/hash-based-snargs-book/hash-based-snargs-book/blob/main/snargs-book.pdf`

<!-- PDF page 112 -->

1. \(\mathsf{RBRState}(\mathsf{inst}, \emptyset) = 0\), where \(\emptyset\) denotes the empty transcript prefix.
2. If a transcript prefix \(\mathsf{trc}\) is empty or ends in a challenge and \(\mathsf{RBRState}(\mathsf{inst}, \mathsf{trc}) = 0\), then \(\mathsf{RBRState}(\mathsf{inst}, \mathsf{trc} \Vert \mathsf{pmsg}) = 0\) for every next prover message \(\mathsf{pmsg}\).
3. If for some instance \(\mathsf{inst}\) and a transcript prefix \(\mathsf{trc}\) that is empty (i=0) or ends in the \(i\)-th challenge with \(\mathsf{RBRState}(\mathsf{inst}, \mathsf{trc}) = 0\), then for any prover message \(\mathsf{pmsg}_{i+1}\) it holds that

    \[
    \Pr_{\mathsf{chall}_{i+1}} [\mathsf{RBRState}(\mathsf{inst}, \mathsf{trc} \vert \mathsf{pmsg}_{i+1} \vert \mathsf{chall}_{i+1}) = 1] \le \epsilon,
    \]

    where \(\mathsf{chall}_{i+1}\) is sampled uniformly from the appropriate challenge space, and the *round-by-round soundness error* \(\epsilon\) depends on the security parameter only.
4. For any complete transcript \(\mathsf{trc}\), if \(\mathsf{RBRState}(\mathsf{inst}, \mathsf{trc}) = 0\) then the verifier rejects.

We say \(\varPi\) has *round-by-round (RBR) soundness* if for all no-instances \(\mathsf{inst} \notin \mathcal{L}\) and all transcripts \(\mathsf{trc}\), \(\epsilon\) is upper bounded by a negligible function of the security parameter. We say that a challenge \(\mathsf{chall}_{i+1}\) is *isolated* if given \(\mathsf{RBRState}(\mathsf{inst}, \mathsf{trc}) = 0\), the event \(\mathsf{RBRState}(\mathsf{inst}, \mathsf{trc} \vert \mathsf{pmsg}_{i+1} \vert \mathsf{chall}_{i+1}) = 1\) depends on \(\mathsf{chall}_{i+1}\) only. We say \(\varPi\) is RBR-sound with *passive prefix* up to \(\mathsf{chall}_i\) if for a partial transcript \(\mathsf{trc}\) ending in \(\mathsf{chall}_{j-1}\), given \(\mathsf{RBRState}(\mathsf{inst}, \mathsf{trc}) = 0\), the event \(\mathsf{RBRState}(\mathsf{inst}, \mathsf{trc} \vert \mathsf{pmsg}_{i+1} \vert \mathsf{chall}_{i+1}) = 1\) is independent of the prefix of \(\mathsf{trc}\) ending in \(\mathsf{chall}_m\) for \(m = \min(i, j-1)\).

**Lemma 10.40.** Let \(\mathsf{SIG} \in \{\mathsf{FAEST}, \mathsf{FAEST\text{-}EM}\}\) and \(\mathcal{R}\) be the relation such that \((\mathbb{x}, \mathbb{w}) \in \mathcal{R}\) if \(\mathbb{x}\) is a public key and \(\mathbb{w}\) the corresponding signing key for the \(\mathsf{SIG}\) signature scheme (with parameters \(\mathtt{param}, \mathtt{param}_{\mathsf{OWF}}, \mathtt{param}_{\mathsf{VOLE}}\) which will be left implicit).

Let \(\ell + d_{\mathsf{zk}} - 1 \le 2^{12}\), \(C + 1 \le 2^{13}\), \(\varepsilon_{\mathsf{v}} := 2^{-4\lambda}(1 + 2^{-4})\), \(\varepsilon_{\mathsf{zk}} := 2^{-\lambda}(1 + 2^{-38})\) and \(d_{\mathsf{zk}} \in \{7, 14\}\). The \(\mathsf{SIG}\) IOP with verifier \(\mathcal{V}_{\mathrm{IOP}}\) has round-by-round soundness with soundness error \(d_{\mathsf{zk}}/2^{\lambda}\), where \(\mathbb{x}\) is not a valid instance of \(\mathcal{R}\).

*Proof of Lemma 10.40.* For the first challenge we use Corollary 10.27, for the second Lemma 4.7 and for the last Lemma 7.3.

The \(\mathsf{SIG}\) IOP is a 4-round IOP; in the first round, \(\mathcal{P}_{\mathrm{IOP}}\) sends

\[
\alpha_1 = (\emptyset, g_1), \qquad g_1 \in (\mathbb{K}^{\ell+n_{\mathsf{mask}}} \cup \{\perp\})^{\mathcal{D}_{\varDelta}} .
\]

From this message, \(\mathsf{RBRState}\) obtains the graph

\[
\mathbf{S}_{g_1} := \{(\varDelta, g_1(\varDelta)) : \varDelta \in \mathcal{D}_{\varDelta},\ g_1(\varDelta) \neq \perp\},
\]

which is fixed before \(\mathsf{chall}_1\) and satisfies \(\lvert \mathbf{S}_{g_1} \rvert \le \lvert \mathcal{D}_{\varDelta} \rvert = 2^{\lambda - w_{\mathsf{grind}}}\). The first message only fixes this graph and does not itself change \(\mathsf{RBRState}\).

After this, \(\mathcal{V}_{\mathrm{IOP}}\) responds with \(\mathsf{chall}_1 = \rho_1\). We now analyze how likely \(\mathsf{chall}_1\) will break soundness in this round by flipping \(\mathsf{RBRState}\) from 0 to 1. Let \(\mathbf{H}_{\mathsf{chall}_1}\) be the linear map implemented by the exact \(\mathsf{VOLEHash}\) input split in \(\mathcal{V}_{\mathrm{IOP}}\), and let \(\mathsf{Bad}_{\mathsf{KOS}}\) be the remaining KOS bad event of Corollary 10.27 for \(\mathbf{S}_{g_1}\) and \(\mathbf{H}_{\mathsf{chall}_1}\). Set \(\mathsf{RBRState}\) to 1 after \(\mathsf{chall}_1\) exactly when \(\mathsf{Bad}_{\mathsf{KOS}}\) occurs, and to 0 otherwise.

*Claim 1.* For every fixed response graph \(\mathbf{S}_{g_1}\), the probability that \(\mathsf{Bad}_{\mathsf{KOS}}\) occurs for an independently sampled \(\mathsf{VOLEHash}\) challenge \(\mathsf{chall}_1\) is at most

\[
\varepsilon_{\mathsf{v}} \binom{\lvert \mathbf{S}_{g_1} \rvert}{3} \le \varepsilon_{\mathsf{v}} \binom{2^{\lambda - w_{\mathsf{grind}}}}{3} .
\]

*Proof.* The proof of Corollary 10.27 applies verbatim to \(\mathbf{S}_{g_1}\). \(\square\)

<!-- PDF page 113 -->

Upon receiving \(\mathsf{chall}_1\), the prover responds with \(m_2 = (\widetilde{\mathbf{u}} \Vert \mathbf{D} \Vert \mathbf{d})\). Conditioning on \(\mathsf{Bad}_{\mathsf{KOS}}\) not occurring and settting

\[
(\mathbf{u}^\star, \mathbf{v}^\star) := \mathcal{E}_{\mathrm{KOS},\mathbf{S}_{g_1}}(\mathbf{H}_{\mathsf{chall}_1}, \widetilde{\mathbf{u}}, \mathbf{D}),
\]

every \((\varDelta, \mathbf{q}) \in \mathbf{S}_{g_1}\) satisfying \(\mathbf{H}_{\mathsf{chall}_1} \mathbf{q} = \mathbf{D} + \varDelta\widetilde{\mathbf{u}}\) also satisfies \(\mathbf{q} = \mathbf{v}^\star + \varDelta\mathbf{u}^\star\). Let

\[
\mathbf{u}^\star = (\mathbf{u}^\star, \bar{\mathbf{u}}^\star_0, \ldots, \bar{\mathbf{u}}^\star_{n_{\mathsf{mask}}-1}), \qquad \mathbf{v}^\star = (\mathbf{V}^\star, \bar{\mathbf{v}}^\star_0, \ldots, \bar{\mathbf{v}}^\star_{n_{\mathsf{mask}}-1}),
\]

where \(\mathbf{u}^\star, \mathbf{V}^\star \in \mathbb{K}^\ell\). Using \(\mathbf{d}\), we can reconstruct the witness \(\mathbf{w}^\star := \mathbf{d} + \mathbf{u}^\star\) and run \(\mathsf{ZK}.\mathsf{OWFProve}\) inside \(\mathsf{RBRState}\) (i.e. apply the computation to the committed witness). For every \(i \in [0..\ell)\), the corresponding formal verifier-side witness commitment is

\[
\rho_i(X) := \mathbf{V}^\star[i] + \mathbf{w}^\star[i]X.
\]

We then apply the verifier side VOLE operations for the constraints, enforcing that every witness coordinate is in \(\{0, 1\}\), and for OWFConstraints to these commitment polynomials and write the resulting vector of polynomials, each of degree at most \(d_{\mathsf{zk}}\), as

\[
\sum_{j=0}^{d_{\mathsf{zk}}-1} \mathbf{A}_j X^j + \mathbf{Z} X^{d_{\mathsf{zk}}}, \quad \mathbf{A}_j, \mathbf{Z} \in \mathbb{K}^C.
\]

The coefficient of \(X^{d_{\mathsf{zk}}}\) is the vector consisting of the constraints enforcing that every coordinate of \(\mathbf{w}^\star\) lies in \(\{0, 1\}\) and the constraints returned by OWFConstraints, all evaluated on \(\mathbf{w}^\star\). So we have that \(\mathbf{Z} \neq 0\), otherwise the former constraints imply \(\mathbf{w}^\star \in \mathbb{F}_2^\ell\), and the remaining constraints show that its first \(\lambda\) bits form a restricted signing key whose public image is \(\mathsf{pk}\), contradicting \(\mathbb{x} \notin \mathcal{L}_{\mathcal{R}}\).

For the first \(d_{\mathsf{zk}} - 1\) extracted mask correlations, we define

\[
p_0 := \bar{\mathbf{v}}^\star_0, \quad p_j := \bar{\mathbf{u}}^\star_{j-1} + \bar{\mathbf{v}}^\star_j \quad (1 \le j \le d_{\mathsf{zk}} - 2), \text{ and } p_{d_{\mathsf{zk}}-1} := \bar{\mathbf{u}}^\star_{d_{\mathsf{zk}}-2}.
\]

Then every response on the effective line satisfies

\[
\sum_{j=0}^{d_{\mathsf{zk}}-1} p_j \varDelta^j = \sum_{j=0}^{d_{\mathsf{zk}}-2} (\bar{\mathbf{v}}^\star_j + \varDelta\bar{\mathbf{u}}^\star_j)\varDelta^j = \sum_{j=0}^{d_{\mathsf{zk}}-2} \bar{\mathbf{q}}_j \varDelta^j.
\]

After the second round, \(\mathcal{V}_{\mathrm{IOP}}\) responds with \(\mathsf{chall}_2 = \rho_2\). We now analyze how likely non-zero commitments are hashed to a commitment of zero, thus breaking soundness and flipping \(\mathsf{RBRState}\) from 0 to 1.

*Claim 2 (ZK Hash check failure).* Let \(\zeta := \mathsf{ZKHash}(\mathsf{chall}_2, (\mathbf{Z} \Vert 0))\) and define the bad event that ZK Hash check fails as \(\mathbf{Z} \neq 0\) but \(\zeta = 0\). The probability that the ZK Hash check fails for an independently chosen hash \(\mathsf{chall}_2\) is at most \(\varepsilon_{\mathsf{zk}}\).

*Proof.* The input \((\mathbf{Z} \Vert 0)\) is nonzero and fixed before \(\mathsf{chall}_2\). The claim follows from Lemma 4.7 showing the \(\varepsilon_{\mathsf{zk}}\)-almost universality of ZKHash under \(C + 1 \le 2^{13}\). \(\square\)

When the state after \(\mathsf{chall}_1\) is 0, define the state after \(\mathsf{chall}_2\) to be 1 exactly when \(\zeta = 0\).

In the third round, \(\mathcal{P}_{\mathrm{IOP}}\) sends

\[
\alpha_3 = (\tilde{a}_0 \Vert \ldots \Vert \tilde{a}_{d_{\mathsf{zk}}-1})
\]

For every \(j \in [0..d_{\mathsf{zk}})\), set \(a_j := \mathsf{ZKHash}(\mathsf{chall}_2, (\mathbf{A}_j \Vert p_j))\). By linearity of ZKHash and the mask identity above, the value \(\tilde{q}\) computed by OWFVerify at every passing response on the effective line is

\[
\tilde{q} = \sum_{j=0}^{d_{\mathsf{zk}}-1} a_j \varDelta^j + \zeta \varDelta^{d_{\mathsf{zk}}}.
\]

<!-- PDF page 114 -->

If the state is still 0, then \(\zeta \neq 0\). The third message fixes all coefficients before \(\mathsf{chall}_3\), and acceptance of the QuickSilver check requires

\[
E(\varDelta) := \sum_{j=0}^{d_{\mathsf{zk}}-1} (\tilde{a}_j - a_j)\varDelta^j - \zeta\varDelta^{d_{\mathsf{zk}}} = 0.
\]

Thus \(E(X)\) is a nonzero polynomial of degree exactly \(d_{\mathsf{zk}}\).

To this, \(\mathcal{V}_{\mathrm{IOP}}\) responds with \(\mathsf{chall}_3 = \rho_3\) and rejects if the \(w_{\mathsf{grind}}\) trailing bits are not all zero. For a valid challenge, the injective CRT map sends its first \(\lambda - w_{\mathsf{grind}}\) bits to a distinct element \(\varDelta \in \mathcal{D}_{\varDelta}\). Since \(E\) has at most \(d_{\mathsf{zk}}\) roots, at most \(d_{\mathsf{zk}}\) of the \(2^\lambda\) raw challenges make the verifier reach a root. Thus the probability that \(\mathsf{RBRState}\) flips in this round is at most

\[
\frac{d_{\mathsf{zk}}}{2^\lambda}.
\]

The fourth prover message is ignored, and the fourth verifier challenge is a fixed dummy value so its RBR error is zero. Leave \(\mathsf{RBRState}\) unchanged on prover messages and retain the value 1 after any bad event. If a complete transcript on a false instance is accepted while \(\mathsf{RBRState} = 0\), then its response belongs to \(\mathbf{S}_{g_1}\) and passes the KOS equation, so it lies on the extracted effective line. The ZK bad event did not occur, so \(\zeta \neq 0\), and the final QuickSilver equality gives \(E(\varDelta) = 0\), which is exactly the third bad event. This contradiction proves that every complete transcript with state 0 is rejected.

Since \(\varepsilon_{\mathsf{zk}} = 2^{-\lambda}(1 + 2^{-38}) < 2^{-\lambda+1}\), we have that \(d_{\mathsf{zk}}/2^\lambda\) is always larger than the soundness error of the second round. Moreover, we have

\[
\varepsilon_{\mathsf{v}} \binom{2^{\lambda - w_{\mathsf{grind}}}}{3} \le \frac{1 + 2^{-4}}{6}\, 2^{-\lambda - 3w_{\mathsf{grind}}} < 2^{-\lambda} \le \frac{d_{\mathsf{zk}}}{2^\lambda},
\]

and therefore the soundness error of the first round is also smaller than the soundness error of the third round. \(\square\)

Finally, let us gather the chain from SRS security to RBR security in one corollary.

**Corollary 10.41.** Consider the setting of Lemma 10.36 for adversary \(\mathcal{A}\) against EUF-KO with random public key, and recall

\[
p = \Pr[\mathsf{ExpEUFRK}^{\mathsf{SIG}}_{\mathcal{A}}(\mathsf{pk}) = 1 \wedge \mathsf{pk} \notin \mathcal{L}_{\mathcal{R}} \mid \mathbf{x} \leftarrow \{0,1\}^{N_{\mathsf{st\text{-}bits}}},\ \mathbf{y} \leftarrow \{0,1\}^{\beta N_{\mathsf{st\text{-}bits}}},\ \mathsf{pk} := (\mathbf{x}, \mathbf{y})].
\]

In particular, \(\mathcal{A}\) makes at most \(Q_0, Q_1, Q_{2,0}, Q_{2,1}, Q_{2,2}, Q_{2,3}, Q_4\) queries to each of the random oracles \(\mathsf{H}_0, \mathsf{H}_1, \mathsf{H}_2^0, \mathsf{H}_2^1, \mathsf{H}_2^2, \mathsf{H}_2^3, \mathsf{H}_4\) respectively. Suppose that \(\ell + d_{\mathsf{zk}} - 1 \le 2^{12}\), \(C + 1 \le 2^{13}\) and \(d_{\mathsf{zk}} \in \{7, 14\}\). Set

\[
Q_{\mathsf{FS}} := Q_{2,0} + Q_{2,1} + Q_{2,2} + Q_{2,3} + 4, \quad Q_C := Q_{2,1} + 1,
\]

and let \(\widehat{Q}_0, \widehat{Q}_1\) include the complete reconstruction performed during final verification; when \(Q_0, Q_1\) count only the adversary’s queries, one may take \(\widehat{Q}_0 := Q_0 + 1\) and \(\widehat{Q}_1 := Q_1 + \tau + 1\). For \(\mathsf{FAEST}\), we have

\[
p \le \frac{Q_{\mathsf{FS}}^2}{2^{2\lambda}} + \frac{(\widehat{Q}_1 + Q_C)^2}{2^{2\lambda}} + \frac{\tau(\widehat{Q}_0 + Q_C)}{2^{\lambda}} + (Q_{2,1} + Q_{2,2} + Q_{2,3} + 8)\frac{d_{\mathsf{zk}}}{2^\lambda}.
\]

For \(\mathsf{FAEST\text{-}EM}\), we have instead

\[
p \le \frac{Q_{\mathsf{FS}}^2}{2^{2\lambda}} + \frac{(\widehat{Q}_1 + Q_C)^2}{2^{2\lambda}} + Q_C \max_t \mathsf{AdvInj}^{\mathsf{PRG}_{2\lambda}}_{\mathcal{B}_t}[L] + (Q_{2,1} + Q_{2,2} + Q_{2,3} + 8)\frac{d_{\mathsf{zk}}}{2^\lambda}
\]

<!-- PDF page 115 -->

*Proof.* First, we apply Lemma 10.36 to turn \(\mathcal{A}\) into an SRS adversary \(\mathcal{A}_1\) with move budget \(Q_{2,1} + Q_{2,2} + Q_{2,3} + 3\) as an interactive proof (IP) system; success is reduced by at most \(Q_{\mathsf{FS}}^2/2^{2\lambda}\). Outside the predecessor-collision event already accounted for in this loss, the simulator stores each commitment attempt under its first-round transcript. Every query to \(\mathsf{H}_2^2\) or \(\mathsf{H}_2^3\) that is forwarded to the SRS game therefore continues the unique commitment attempt created by a preceding query to \(\mathsf{H}_2^1\) and does not create a new first-message attempt. Hence the \(Q_{2,1}\) queries to \(\mathsf{H}_2^1\) create at most \(Q_{2,1}\) commitment attempts, and the final verification can create at most one additional attempt, so we can take \(Q_C := Q_{2,1} + 1\). Secondly, we apply Lemma 10.38 to turn the SRS IP adversary into an SRS IOP adversary \(\mathcal{A}_2\) which requires one additional move in the SRS IOP game; success is reduced by at most \((\widehat{Q}_1 + Q_C)^2/2^{2\lambda} + \tau(\widehat{Q}_0 + Q_C)/2^\lambda\) for \(\mathsf{FAEST}\), and by at most \((\widehat{Q}_1 + Q_C)^2/2^{2\lambda} + Q_C \max_t \mathsf{AdvInj}^{\mathsf{PRG}_{2\lambda}}_{\mathcal{B}_t}[L]\) for \(\mathsf{FAEST\text{-}EM}\). Finally, we apply [CY24, Theorem 31.2.1] to the SRS IOP adversary \(\mathcal{A}_2\), which makes at most \(Q_{2,1} + Q_{2,2} + Q_{2,3} + 4\) moves. Only transcripts with \(\mathsf{pk} \notin \mathcal{L}_{\mathcal{R}}\) contribute to the state-restoration soundness event. By Lemma 10.40 and the assumed bounds on \(\ell + d_{\mathsf{zk}} - 1\) and \(C + 1\), the RBR soundness error satisfies

\[
\varepsilon^{\mathsf{rbr}}_{\mathsf{IOP}} \le \frac{d_{\mathsf{zk}}}{2^\lambda}.
\]

Since the IOP has four rounds, [CY24, Theorem 31.2.1] bounds the success probability of \(\mathcal{A}_2\) by

\[
\bigl(Q_{2,1} + Q_{2,2} + Q_{2,3} + 4 + 4\bigr)\frac{d_{\mathsf{zk}}}{2^\lambda} = \bigl(Q_{2,1} + Q_{2,2} + Q_{2,3} + 8\bigr)\frac{d_{\mathsf{zk}}}{2^\lambda}.
\]

This yields the claim. \(\square\)

### 10.10 EUF-CMA

**Theorem 10.42 (\(\mathsf{FAEST}\) is \(\mathsf{EUF\text{-}CMA}\) secure).** Let \(\rho\) be chosen uniformly at random on every signing invocation. Let \(\mathsf{H}_0, \mathsf{H}_1, \mathsf{H}_2^0, \mathsf{H}_2^1, \mathsf{H}_2^2, \mathsf{H}_2^3, \mathsf{H}_4\) and \(\mathsf{H}_5\) be modeled as random oracles and \(\mathsf{H}_3\) be a PRF<sup>24</sup>. Then for any PPT adversary \(\mathcal{A}\) which makes \(Q_{\mathsf{sig}} \le 2^{64}\) queries to \(\mathcal{O}_{\mathsf{sig}}\) and \(Q_0, Q_1, Q_{2,0}, Q_{2,1}, Q_{2,2}, Q_{2,3}\), \(Q_4\) and \(Q_5\) queries to \(\mathsf{H}_0, \mathsf{H}_1, \mathsf{H}_2^0, \mathsf{H}_2^1, \mathsf{H}_2^2, \mathsf{H}_2^3\), \(\mathsf{H}_4\) and \(\mathsf{H}_5\) respectively, there is a PPT adversary \(\mathcal{A}'\) such that

\[
\begin{aligned}
\mathsf{AdvEUFCMA}^{\mathsf{FAEST}}_{\mathcal{A}}&[Q_{\mathsf{sig}}] \le 2 \cdot \mathsf{AdvEUFKO}^{\mathsf{FAEST}}_{\mathcal{A}'} \\
&+ 2 \cdot Q_{\mathsf{sig}} \cdot \Bigl(\mathsf{AdvPRF}^{\mathsf{H}_3} + \mathsf{AdvPRP}^{\mathsf{PRG}_{\mathsf{root}}}[1] + \lceil \log(L) - 1 \rceil \cdot \mathsf{AdvPRP}^{\mathsf{PRG}_{2\lambda}}[1]\Bigr) \\
&+ 2 \cdot Q_{\mathsf{sig}} \cdot \Bigl(\mathsf{AdvPRP}^{\mathsf{leaf}}_{\mathcal{B}_{2,3}}\Bigr) \\
&+ 2 \cdot Q_{\mathsf{sig}} \cdot \Bigl(\mathsf{AdvPRP}^{\mathsf{PRG}_{\mathsf{root}}}_{\mathcal{B}_{1,1}}[1] + \tau \cdot \Bigl(\lceil \log(L) - 1 \rceil \cdot \mathsf{AdvPRP}^{\mathsf{PRG}_{2\lambda}}_{\mathcal{B}_1}[1] + \mathsf{AdvPRP}^{\mathsf{leaf}}_{\mathcal{B}_{2,3}}\Bigr)\Bigr) \\
&+ 2 \cdot \frac{Q_{\mathsf{sig}}(2Q_1 + Q_{2,0} + Q_{2,1}) + (2\tau + 3)\binom{Q_{\mathsf{sig}}}{2} + \binom{Q_{2,0}}{2}}{2^{2\lambda}} \\
&+ 2 \cdot Q_{\mathsf{sig}} \cdot \Bigl(\frac{Q_{\mathsf{sig}} + Q_{2,1} + Q_{2,2}}{2^{8\lambda+64}} + \frac{Q_{\mathsf{sig}} + Q_{2,2} + Q_{2,3}}{2^{3\lambda+64}}\Bigr) \\
&+ 2 \cdot Q_{\mathsf{sig}}\, 2^{-\lambda} + 2\lambda\bigl(Q_{\mathsf{sig}}Q_5 + 2n_{\mathsf{mult}}Q_{\mathsf{sig}}^2\bigr)2^{-(128+\lambda)} + 2 \cdot \frac{8(Q_5 + n_{\mathsf{mult}}) + 4}{2^\lambda}
\end{aligned}
\]

where \(\mathsf{AdvPRP}^{\mathsf{leaf}}\) (and, in the proof below, \(a_{\mathsf{leaf}}\)) denote the variant-dependent leaf terms defined in Lemma 10.24, so the bound covers both \(\mathsf{FAEST}\) and \(\mathsf{FAEST\text{-}EM}\).

Note that Theorem 10.42 only applies to randomized signing where \(\rho\) is chosen uniformly by the signer. After proving the statement, we will summarize how the proof has to be adjusted when setting \(\rho = 0^\lambda\) in Corollary 10.43.

<sup>24</sup>Specifically, \(\mathsf{H}_3(\mathsf{sk} \Vert \mu \Vert \rho) = \mathsf{PRF}(\rho, \mathsf{sk} \Vert \mu)\) is a PRF keyed by \(\rho\) and applied to \(\mathsf{sk} \Vert \mu\).

<!-- PDF page 116 -->

*Proof.* Let \(\mathcal{A}\) be an arbitrary adversary against the \(\mathsf{EUF\text{-}CMA}\) security of \(\mathsf{FAEST}\). We define a sequence of games which begins with \(\mathcal{A}\) playing the real \(\mathsf{EUF\text{-}CMA}\) game, where the signing oracle \(\mathcal{O}_{\mathsf{sig}}\) uses the real secret key \(\mathsf{sk}\) to compute signatures, and ends with \(\mathcal{O}_{\mathsf{sig}}\) simulating signatures without using \(\mathsf{sk}\).

We then define the reduction \(\mathcal{B}\) playing in the \(\mathsf{EUF\text{-}KO}\) game to play the role of \(\mathcal{O}_{\mathsf{sig}}\) for \(\mathcal{A}\) in the final game of the sequence and to output the forgery that \(\mathcal{A}\) outputs. From this definition, it follows that \(\mathcal{B}\) is successful in the \(\mathsf{EUF\text{-}KO}\) game whenever \(\mathcal{A}\) is in the final game.

The sequence of games is defined as follows:

\(\mathsf{G}_1\)**:** \(\mathcal{A}\) plays the \(\mathsf{EUF\text{-}CMA}\) game with a real signature oracle. Clearly, we have:

\[
\Pr[\mathsf{G}_1 = 1] = \mathsf{AdvEUFCMA}^{\mathsf{FAEST}}_{\mathcal{A}}[Q_{\mathsf{sig}}]. \tag{13}
\]

\(\mathsf{G}_2\)**:** \(\mathcal{O}_{\mathsf{sig}}\) samples \(r \in \{0,1\}^\lambda\) and \(\mathsf{iv}^{\mathsf{pre}} \in \{0,1\}^{128}\) at random instead of computing \(\mathsf{H}_3(\mathsf{sk} \Vert \mu \Vert \rho)\). The difference between this game and the previous one reduces to the PRF security of \(\mathsf{H}_3\) with secret key \(\rho\). Since we need to change \((r, \mathsf{iv}^{\mathsf{pre}})\) in every query to \(\mathcal{O}_{\mathsf{sig}}\), we run a hybrid argument and obtain:

\[
\Pr[\mathsf{G}_1] \le \Pr[\mathsf{G}_2] + Q_{\mathsf{sig}} \cdot \mathsf{AdvPRF}^{\mathsf{H}_3}. \tag{14}
\]

\(\mathsf{G}_3\)**:** \(\mathcal{O}_{\mathsf{sig}}\) samples \(\mathsf{chall}_1 \in \{0,1\}^{8\lambda+64}\) at random in every query. When \(\mu \Vert \mathsf{com} \Vert \boldsymbol{c}_1 \Vert \ldots \Vert \boldsymbol{c}_{\tau-1} \Vert \mathbf{c}_{\mathsf{mult}} \Vert \mathsf{iv}^{\mathsf{pre}}\) is queried to \(\mathsf{H}_2^1\), game \(\mathsf{G}_3\) aborts if this query to \(\mathsf{H}_2^1\) has already been made during the game; otherwise program \(\mathsf{H}_2^1\) to output \(\mathsf{chall}_1\) on this input.

We argue indistinguishability by reduction to unpredictability as stated in Lemma 10.25. We use a hybrid argument, where \(\mathsf{G}_{3,i}\) implements the abort only for the first \(i\) queries to \(\mathcal{O}_{\mathsf{sig}}\). Clearly, \(\mathsf{G}_{3,0} = \mathsf{G}_2\) and \(\mathsf{G}_{3,Q_{\mathsf{sig}}} = \mathsf{G}_3\). Moreover, \(\mathsf{G}_{3,i-1}\) and \(\mathsf{G}_{3,i}\) only differ in the \(i\)-th \(\mathcal{O}_{\mathsf{sig}}\) query, and only if \(\mathcal{A}\) predicted the query \(\mu \Vert \mathsf{com} \Vert \boldsymbol{c}_1 \Vert \ldots \Vert \boldsymbol{c}_{\tau-1} \Vert \mathbf{c}_{\mathsf{mult}} \Vert \mathsf{iv}^{\mathsf{pre}}\). If the \(i\)-th query repeats a pair \((\rho, \mu)\), the two adjacent hybrids are identical because both replay the response recorded in \(\mathsf{G}_2\). The \(i\)-th reduction \(\mathcal{A}_{\mathsf{unpred},i}\) to unpredictability for a fresh pair plays unpredictability game in Lemma 10.25 such that it emulates \(\mathsf{G}_{3,i}\), except that for the \(i\)-th \(\mathcal{O}_{\mathsf{sig}}\)-query, it outputs its current state, the IV label \(\mu\) (the digest of the \(i\)-th signing query), and the list obtained from all previous correctly typed queries to \(\mathsf{H}_2^1\) whose first component is \(\mu\), after deleting that component from each query (where the attacker may have guessed \(\mathsf{com}\)), receives the tuple \(C\) (containing \(\mathsf{com}, \mathbf{c}_1, \ldots, \mathbf{c}_{\tau-1}, \mathbf{c}_{\mathsf{mult}}\), as well as \(\mathsf{decom}\), \(\mathbf{u}\), \(\mathbf{V}\) and the mask correlations needed to complete the signature) and \(\mathsf{iv}^{\mathsf{pre}}\) from the unpredictability experiment (instead of running VOLECommit), and then continues from there. For such a fresh pair, by construction, \(\mathsf{G}_{3,i-1} = 1 \iff \mathsf{ExpUnpred}^{\mathsf{VOLECommit},\hat{\ell},\mathtt{param},\mathtt{param}_{\mathsf{VOLE}}}_{0,\mathcal{A}_{\mathsf{unpred},i}} = 1\) and \(\mathsf{G}_{3,i} = 1 \iff \mathsf{ExpUnpred}^{\mathsf{VOLECommit},\hat{\ell},\mathtt{param},\mathtt{param}_{\mathsf{VOLE}}}_{1,\mathcal{A}_{\mathsf{unpred},i}} = 1\). Before the \(i\)-th signing query, this reduction has made at most \(Q_1 + (i-1)(\tau+1)\) queries to \(\mathsf{H}_1\), and the displayed list has size at most \(Q_{2,1} + i - 1\). Thus, from Lemma 10.25 and a hybrid argument we get

\[
\begin{aligned}
\Pr[\mathsf{G}_2 = 1] \le{} & \Pr[\mathsf{G}_3 = 1] + e^{(\beta^2_{\mathsf{root}} + 4\lceil \log(L)-1 \rceil \beta^2 + a^2_{\mathsf{leaf}})/2^{128}} \cdot \Bigl(Q_{\mathsf{sig}} \cdot \Bigl(\mathsf{AdvPRP}^{\mathsf{PRG}_{\mathsf{root}}}_{\mathcal{B}_{1.1}}[1] + \\
& \lceil \log(L) - 1 \rceil \cdot \mathsf{AdvPRP}^{\mathsf{PRG}_{2\lambda}}_{\mathcal{B}_1}[1] + \mathsf{AdvPRP}^{\mathsf{leaf}}_{\mathcal{B}_{2,3}}\Bigr) \\
& + \frac{Q_{\mathsf{sig}}(2Q_1 + Q_{2,1}) + (2\tau + 3)\binom{Q_{\mathsf{sig}}}{2}}{2^{2\lambda}}\Bigr),
\end{aligned} \tag{15}
\]

where we substituted the instance-dependent counts \(Q_1 + (i-1)(\tau+1)\) and \(Q_{2,1} + i - 1\) into the statistical term of Lemma 10.25 and used \(\sum_{i=1}^{Q_{\mathsf{sig}}} (i-1) = \binom{Q_{\mathsf{sig}}}{2}\); since the bound of Lemma 10.25 is additive, the exponential factor does not compound over the hybrid steps.

<!-- PDF page 117 -->

\(\mathsf{G}_4\)**:** \(\mathcal{O}_{\mathsf{sig}}\) samples \(\mathsf{chall}_2 \in \{0,1\}^{3\lambda+64}\) at random in every query. When \(\mathsf{chall}_1 \Vert \tilde{\mathbf{u}} \Vert \widetilde{\mathbf{V}} \Vert \mathbf{d}\) is queried to \(\mathsf{H}_2^2\), abort if this query to \(\mathsf{H}_2^2\) has already been made during the game; otherwise program \(\mathsf{H}_2^2\) to output \(\mathsf{chall}_2\) on this input.

\(\mathsf{G}_4\) can only abort if a query starting with \(\mathsf{chall}_1\) has been made to \(\mathsf{H}_2^2\); since \(\mathsf{chall}_1\) is fresh because of \(\mathsf{G}_3\), by a hybrid argument, we get:

\[
\Pr[\mathsf{G}_3 = 1] \le \Pr[\mathsf{G}_4 = 1] + Q_{\mathsf{sig}} \cdot \frac{Q_{\mathsf{sig}} + Q_{2,2}}{2^{8\lambda+64}}.
\]

\(\mathsf{G}_5\)**:** \(\mathcal{O}_{\mathsf{sig}}\) samples \(\mathsf{chall}_3 \in \{0,1\}^\lambda\) at random in every query in every iteration of \(\mathsf{FAEST}.\mathsf{Sign}\), for at most \(2^{32}\) iterations, until the loop ends with \(\mathsf{chall}_3[\lambda - w_{\mathsf{grind}}) = 0^{w_{\mathsf{grind}}}\) and \(I = \mathsf{DecodeAllChall}_3(\mathsf{chall}_3; \mathtt{param})\) such that \(\mathsf{decom}_I \neq \bot\); if no such iteration exists, it returns \(\bot\), exactly as \(\mathsf{FAEST}.\mathsf{Sign}\). When \(\mathsf{chall}_2 \Vert (\tilde{a}_j)_{j \in [0..d_{\mathsf{zk}})} \Vert \mathsf{ctr}\) is queried to \(\mathsf{H}_2^3\), abort if this query to \(\mathsf{H}_2^3\) has already been made during the game; otherwise program \(\mathsf{H}_2^3\) to output \(\mathsf{chall}_3\) on this input.

\(\mathsf{G}_5\) can only abort if a query starting with \(\mathsf{chall}_2\) has been previously made to \(\mathsf{H}_2^3\); since \(\mathsf{chall}_2\) is fresh because of \(\mathsf{G}_4\), by a hybrid argument, we get:

\[
\Pr[\mathsf{G}_4 = 1] \le \Pr[\mathsf{G}_5 = 1] + Q_{\mathsf{sig}} \cdot \frac{Q_{\mathsf{sig}} + Q_{2,3}}{2^{3\lambda+64}}.
\]

Observe that the relevant elements of this game are now compatible with the hiding experiment for VOLECommit described in Lemma 10.24.

\(\mathsf{G}_6\)**:** \(\mathcal{O}_{\mathsf{sig}}\) replaces the call to VOLECommit by uniformly sampling \(\mathbf{u}, (\boldsymbol{c}_i)_{i \in [1..\tau)}, \mathbf{c}_{\mathsf{mult}}\) as well as \((\overline{\mathbf{u}}_m)_{m \in [0..n_{\mathsf{mask}})}\), programming \(\mathsf{H}_5\) as described in Lemma 10.24 and computing \(\mathbf{V}, \overline{\mathbf{v}}_m\) such that the VOLE relation holds with the \(\varDelta\) and \(\mathbf{q}_i, \mathbf{q}_m\) values that result from \(\mathsf{chall}_3\).

In the reduction, we sample \(\mathsf{chall}_3\) as in game \(\mathsf{G}_5\), except that we replace the successful challenge \(\mathsf{chall}_3\) (where \(\mathsf{chall}_3[\lambda - w_{\mathsf{grind}}) = 0^{w_{\mathsf{grind}}}\) and \(\mathsf{decom}_I \neq \bot\)) with the challenge of the hiding game. This game perfectly corresponds to game \(\mathsf{G}_5\) when \(b = 0\), i.e. the real VOLECommit is used, or \(\mathsf{G}_6\) when \(b = 1\). From the opening returned by the hiding oracle, the reduction runs VOLEReconstruct to obtain \(\mathbf{Q}\) and \((\bar{\mathbf{q}}_m)_m\), and then sets \(\mathbf{V} = \mathbf{Q} + \varDelta\mathbf{u}\) and \(\bar{\mathbf{v}}_m = \bar{\mathbf{q}}_m + \varDelta\bar{\mathbf{u}}_m\). To see this, note that \(\mathsf{decom}_I \neq \bot\) is derivable given only \(I\) (Remark 10.23), and thus embedding \(\mathsf{chall}_3\) obtained from the hiding game for the successful counter \(\mathsf{ctr}\) poses no problem as \(\mathsf{decom}_I\) is not needed to check if \(\mathsf{chall}_3\) satisfies \(\mathsf{chall}_3[\lambda - w_{\mathsf{grind}}) = 0^{w_{\mathsf{grind}}}\) and \(\mathsf{decom}_I \neq \bot\). Moreover, since game \(\mathsf{G}_5\) establishes that programming works (or the game aborts), we can sample all \(\mathsf{chall}_3\) ahead of time. The reduction invokes the hiding oracle on each fresh pair \((\rho, \mu^j)\) and supplies the current message digest \(\mu^j\), while a repeated pair is answered with the response recorded in \(\mathsf{G}_2\); if the bounded loop is exhausted, the hiding-oracle response is discarded and the signing query returns \(\bot\). Hence there are at most \(Q_{\mathsf{sig}}\) hiding-oracle invocations, their adaptively chosen labels are covered by the experiment, and \(\mathsf{iv}^j = \mathsf{H}_4(\mathsf{iv}^{\mathsf{pre},j} \Vert \mu^j)\) matches the scheme. The \(\mathsf{H}_5\) queries made when the final forgery is verified occur after all hiding-oracle invocations and therefore do not enter the \(Q_5\) programming-failure bound.

By Lemma 10.24, a hybrid argument, and applying \(K_{\max} = \lambda\), the change in success is therefore bounded as

\[
\begin{aligned}
\Pr[\mathsf{G}_5 = 1] \le{} & e^{Q_{\mathsf{sig}} \cdot (\beta^2_{\mathsf{root}} + 4\tau\lceil \log(L)-1 \rceil \beta^2 + \tau a^2_{\mathsf{leaf}})/2^{128}} \cdot \Bigl(\Pr[\mathsf{G}_6 = 1] + \\
& Q_{\mathsf{sig}}\mathsf{AdvPRP}^{\mathsf{PRG}_{\mathsf{root}}}_{\mathcal{B}_{1,1}}[1] + Q_{\mathsf{sig}} \cdot \tau \cdot \Bigl(\lceil \log(L) - 1 \rceil \cdot \mathsf{AdvPRP}^{\mathsf{PRG}_{2\lambda}}_{\mathcal{B}_1}[1] + \mathsf{AdvPRP}^{\mathsf{leaf}}_{\mathcal{B}_{2,3}}\Bigr) \\
& + 2^{-\lambda} + Q_{\mathsf{sig}} 2^{-\lambda} + \lambda\bigl(Q_{\mathsf{sig}}Q_5 + 2n_{\mathsf{mult}}Q_{\mathsf{sig}}^2\bigr)2^{-(128+\lambda)}\Bigr)
\end{aligned}
\]

After this change, the distribution of \(\mathbf{u}, \mathbf{V}, (\overline{\mathbf{u}}_m, \overline{\mathbf{v}}_m)_{m \in [0..n_{\mathsf{mask}})}\) is uniform (conditioned on fulfilling the VOLE relation) and independent of the VOLE commitments \((\boldsymbol{c}_i)_{i \in [1..\tau)}\) as well as \(\mathbf{c}_{\mathsf{mult}}\).

<!-- PDF page 118 -->

\(\mathsf{G}_7\)**:** In every query, \(\mathcal{O}_{\mathsf{sig}}\) samples \(\tilde{\boldsymbol{u}}\) and \(\tilde{\mathbf{V}}\) at random (while being consistent with the VOLE relation defined by \(\tilde{\mathbf{Q}}\) and \(\varDelta\)) instead of computing VOLEHash during the signing. It then adjusts \((\overline{\mathbf{u}}_m, \overline{\mathbf{v}}_m)_{m \in [d_{\mathsf{zk}}-1..d_{\mathsf{zk}}+2]}\) to match \(\tilde{\boldsymbol{u}}\) and \(\tilde{\mathbf{V}}\) when VOLEHash is applied under challenge \(\mathsf{chall}_1\) to \(\mathbf{u}^h_0, \mathbf{V}^h_0\).

Since \((\overline{\mathbf{u}}_m, \overline{\mathbf{v}}_m)_{m \in [d_{\mathsf{zk}}-1..d_{\mathsf{zk}}+2]}\) are uniformly random (conditioned on fulfilling the VOLE relation) because of \(\mathsf{G}_6\), and VOLEHash is \(\mathbb{F}^{\ell+d_{\mathsf{zk}}-1}_{2^\lambda}\)-hiding by Lemma 4.6, this game is perfectly indistinguishable from the previous one.

\(\mathsf{G}_8\)**:** In every query, \(\mathcal{O}_{\mathsf{sig}}\) samples \(\tilde{a}_0, \ldots, \tilde{a}_{d_{\mathsf{zk}}-1}\) uniformly at random (while being consistent with the VOLE relation) instead of computing ZKHash. It then computes OWFProve, but adjusts \((\overline{\mathbf{u}}_m, \overline{\mathbf{v}}_m)_{m \in [0..d_{\mathsf{zk}}-1)}\) to match \(\tilde{a}_0, \ldots, \tilde{a}_{d_{\mathsf{zk}}-1}\) when ZKHash is applied under challenge \(\mathsf{chall}_2\).

Since the respective elements \((\overline{\mathbf{u}}_m, \overline{\mathbf{v}}_m)_{m \in [0..d_{\mathsf{zk}}-1)}\) are uniformly random (conditioned on fulfilling VOLE relation) because of \(\mathsf{G}_6\), and ZKHash is \(\mathbb{F}^{\ell}_{2^\lambda}\)-hiding by Lemma 4.7, the distribution of \((\tilde{a}_0, \ldots, \tilde{a}_{d_{\mathsf{zk}}-1})\) is unchanged and this game is perfectly indistinguishable from the previous one.

\(\mathsf{G}_9\)**:** Now that the computation of \(\tilde{a}_0, \ldots, \tilde{a}_{d_{\mathsf{zk}}-1}\) is independent of \(\mathbf{w}\), \(\mathcal{O}_{\mathsf{sig}}\) will sample \(\mathbf{d}\) uniformly at random in every query instead of computing \(\mathbf{d} := \mathbf{w} + \mathbf{u}\).

This does not change the distribution of \(\mathbf{d}\) because \(\mathbf{u}\) is uniform since \(\mathsf{G}_6\), hence this game is perfectly indistinguishable from the previous one.

In \(\mathsf{G}_9\), we see that the distribution of \(\sigma\) produced by \(\mathcal{O}_{\mathsf{sig}}\) no longer depends on the secret key \(\mathsf{sk}\) and the success probability of \(\mathcal{A}\). However, we cannot yet reduce to EUF-KO as we must show that none of the points programmed into the RO by the simulator has aided the attacker in creating a forgery. For \(\mathsf{H}_2^0\) to be useful in a forgery we know that, as we only want to achieve weak EUF-CMA security, the input has to be different while still generating the same \(\mu\) as \(\mathsf{msg}\) must differ. Thus, any aid on a programmed point is due to a successful multi-instance second preimage attack on the outputs of \(\mathsf{H}_2^0\) generated during signature simulation. Assuming that the attack was not successful on \(\mathsf{H}_2^0\), an attacker might succeed with the same strategy on \(\mathsf{H}_2^1\) or \(\mathsf{H}_2^2\) with the inputs of the other hash functions being different. Lastly, a query to \(\mathsf{H}_5\) (either by the adversary, or during verification of the forgery) may hit a point programmed by the simulation, which we must also exclude. To address this, we add additional hybrids and aborts whenever the forgery uses RO queries that depend on RO points programmed by the simulation.

\(\mathsf{G}_{10}\)**:** This game aborts if \(\mathsf{H}_4\) is not \(K_{\max}\)-preimage bounded. By Corollary 10.18, \(\Pr[\mathsf{G}_9 = 1] \le \Pr[\mathsf{G}_{10} = 1] + 2^{-\lambda}\). (Since this condition is not efficiently checkable, we will drop it before the EUF-KO game hop, to avoid an inefficient reduction.)

\(\mathsf{G}_{11}\)**:** Let \(\mathcal{L}_0\) be the list of all queries made to \(\mathsf{H}_2^0\). Equivalently, let \(\mathcal{L}_1\) be the list of all queries made to \(\mathsf{H}_2^1\) and \(\mathcal{L}_2\) be the list of all queries made to \(\mathsf{H}_2^2\). Lastly, let \(\mathcal{L}_5\) be the list of query-response pairs \(((\mathsf{iv}, e, L_e), y)\) to \(\mathsf{H}_5\). Note that these lists contain all queries, both added by the reduction and made by \(\mathcal{A}\). In this hybrid, we abort whenever

- there is a collision \((x_0, y), (x_1, y) \in \mathcal{L}_0\) with \(x_0 \neq x_1\) where either exactly one query was made by \(\mathcal{O}_{\mathsf{sig}}\) or both queries were made by \(\mathcal{A}\), or any such collision in \(\mathcal{L}_1\) or \(\mathcal{L}_2\) where one query was programmed by the reduction and the other generated by \(\mathcal{A}\) or by the challenger; or
- any query \((\mathsf{iv}, e, L_e) \in \mathcal{L}_5\), made either by \(\mathcal{A}\) or by the challenger when verifying the forgery, hits a point that was programmed by the reduction.

Towards bounding the abort probability, we first bound the probability that an abort occurs for \(\mathsf{H}_2^0\), \(\mathsf{H}_2^1\), or \(\mathsf{H}_2^2\) by

\[
\begin{aligned}
&\frac{Q_{\mathsf{sig}} \cdot (Q_{2,0} + 1) + \binom{Q_{2,0}}{2}}{2^{2\lambda}} + \frac{Q_{\mathsf{sig}} \cdot (Q_{2,1} + 1)}{2^{8\lambda+64}} + \frac{Q_{\mathsf{sig}} \cdot (Q_{2,2} + 1)}{2^{3\lambda+64}} \\
&\qquad < \frac{Q_{\mathsf{sig}}Q_{2,0} + \binom{Q_{2,0}}{2}}{2^{2\lambda}} + Q_{\mathsf{sig}} \cdot \left(\frac{Q_{2,1}}{2^{8\lambda+64}} + \frac{Q_{2,2}}{2^{3\lambda+64}}\right) + 2^{-\lambda}.
\end{aligned}
\]

<!-- PDF page 119 -->

All terms trivially follow using standard bounds on multi-instance second preimage resistance, with the additional \(\binom{Q_{2,0}}{2}\) term accounting for collisions between two adversarial \(\mathsf{H}_2^0\) queries, and the additional +1 accounting for the challenger’s queries needed to verify the forgery, and the inequality using \(Q_{\mathsf{sig}} \le 2^{64}\). Next, we bound the probability that an abort occurs due to \(\mathsf{H}_5\) by

\[
\frac{8(Q_5 + n_{\mathsf{mult}}) + 1}{2^\lambda}.
\]

To achieve this bound without a \(Q_{\mathsf{sig}}\) factor (which is particularly important here, since this is the only term with denominator \(2^\lambda\)), we bound the *IV multiplicity* \(M_{\max}\): the maximum over \(v \in \{0,1\}^{128}\) of the number of distinct stored signing responses, generated for fresh pairs \((\rho, \mu)\), with \(\mathsf{iv} = v\).

From \(\mathsf{G}_{10}\), \(\mathsf{H}_4\) is \(K_{\max}\)-preimage bounded, so every \(x \mapsto \mathsf{H}_4(x \Vert \mu)\) is at most \(K_{\max}\)-to-one, for all \(\mu \in \{0,1\}^{2\lambda}\). Since \(\mathsf{G}_2\), each fresh pair \((\rho, \mu^j)\) draws \(\mathsf{iv}^{\mathsf{pre},j} \leftarrow \{0,1\}^{128}\) independently of \(\mathsf{H}_4\) and of the preceding transcript, so Lemma 10.17 applied to \(F = \mathsf{H}_4(\cdot \Vert \mu^j)\) gives, for every \(v \in \{0,1\}^{128}\) that is determined before the \(j\)-th response,

\[
\Pr[\mathsf{iv}^j = v \mid \text{transcript before response } j] \le K_{\max} 2^{-128}.
\]

Now set \(K := \lambda/56 + 3\) and order the stored responses by time. If \(M_{\max} \ge K\), then some \(K\) of them, say \(j_1 < \cdots < j_K\), share an IV; putting \(v := \mathsf{iv}^{j_1}\), which is determined before response \(j_2\), and chaining the above bound over \(j_2, \ldots, j_K\) yields, using \(K_{\max} = \lambda \le 2^8\) and \(Q_{\mathsf{sig}} \le 2^{64}\),

\[
\Pr[M_{\max} \ge K] \le \binom{Q_{\mathsf{sig}}}{K} \Bigl(\frac{K_{\max}}{2^{128}}\Bigr)^{K-1} \le 2^{64K} \cdot 2^{(8-128)(K-1)} = 2^{120-56K} \le 2^{-\lambda}.
\]

The event \(M_{\max} \ge K\) and the preimage check from \(\mathsf{G}_{10}\) depend only on \(\mathsf{H}_4\), the \(\mathsf{iv}^{\mathsf{pre}}\) values, and \(\mathcal{A}\)’s messages, so both are independent of the offsets \(\mathbf{u}^j[0..\lambda)\) that hide the programmed \(\mathsf{H}_5\) positions \((\mathsf{iv}, e, L_e^{\gamma_e \oplus 1})\).

We now bound the probability that any of the at most \(Q_5 + n_{\mathsf{mult}}\) \(\mathsf{H}_5\) queries – by \(\mathcal{A}\) or by the challenger in \(\mathsf{Verify}\) – hits a programmed point, considering the first such query. After games \(\mathsf{G}_6\)–\(\mathsf{G}_9\), fix all randomness except one offset \(\mathbf{u}^j[0..\lambda)\). Conditioned on the preceding programming operations succeeding and on no earlier query hitting a programmed point, every condition involving this offset excludes at most one of its values. The equal-label condition excludes one value, the adversarial and final-verification queries exclude at most \(Q_5 + n_{\mathsf{mult}}\) values, and the internal queries and programming operations of the other signatures exclude at most \(2n_{\mathsf{mult}}(Q_{\mathsf{sig}} - 1)\) values. Consequently, every offset has conditional point probability at most

\[
\bigl(2^\lambda - 1 - Q_5 - n_{\mathsf{mult}} - 2n_{\mathsf{mult}}(Q_{\mathsf{sig}} - 1)\bigr)^{-1}.
\]

A query \((\mathsf{iv}, e, x)\) can then match at most one programmed point per distinct stored signing response with the same \((\mathsf{iv}, e)\), of which there are up to \(M_{\max} \le K - 1\). A union bound over the queries and the event \(M_{\max} \ge K\) gives

\[
\begin{aligned}
\Pr[\mathrm{abort}_5] \le{} & (Q_5 + n_{\mathsf{mult}}) \cdot \frac{K - 1}{2^\lambda - 1 - Q_5 - n_{\mathsf{mult}} - 2n_{\mathsf{mult}}(Q_{\mathsf{sig}} - 1)} + 2^{-\lambda} \\
\le{} & \frac{6(Q_5 + n_{\mathsf{mult}})}{2^\lambda - 1 - Q_5 - n_{\mathsf{mult}} - 2n_{\mathsf{mult}}(Q_{\mathsf{sig}} - 1)} + 2^{-\lambda} \\
\le{} & \frac{8(Q_5 + n_{\mathsf{mult}}) + 1}{2^\lambda}
\end{aligned}
\]

where the last inequality relies on \(1 + Q_5 + n_{\mathsf{mult}} + 2n_{\mathsf{mult}}(Q_{\mathsf{sig}} - 1) \le 2^{\lambda-2}\), which holds for the proposed parameters and \(Q_{\mathsf{sig}} \le 2^{64}\) whenever the final bound is nontrivial (for larger \(Q_5\) the final bound holds trivially).

<!-- PDF page 120 -->

\(\mathsf{G}_{11}\) does not contain any dependency on \(\mathsf{H}_2^3\). To see why this is the case, notice that the input to \(\mathsf{H}_2^3\) contains \(\mathsf{chall}_2\) which itself depends on \(\mathsf{chall}_1\) and \(\mu\). By assumption, for a successful forgery, it must be that neither \(\mu\) nor \(\mathsf{chall}_1\) or \(\mathsf{chall}_2\) in the forgery are outputs programmed by the simulator (otherwise this was already captured in the above hybrid). Thus, the forgery must contain an input \(\mathsf{chall}_2\) to \(\mathsf{H}_2^3\) that was not queried before. Hence, none of the \(Q_{\mathsf{sig}}\) programmed points in \(\mathsf{H}_2^3\) can be used to create a valid forgery.

Taking together the intermediate advantages, we arrive at

\[
\begin{aligned}
\Pr[\mathsf{G}_1 = 1] \le{} & \rho_{\mathsf{CMA}} \Pr[\mathsf{G}_{11} = 1] \\
& + \rho_{\mathsf{CMA}} Q_{\mathsf{sig}} \Bigl(\mathsf{AdvPRF}^{\mathsf{H}_3} + \mathsf{AdvPRP}^{\mathsf{PRG}_{\mathsf{root}}}[1] \\
& \qquad\qquad + \lceil \log(L) - 1 \rceil \mathsf{AdvPRP}^{\mathsf{PRG}_{2\lambda}}[1] + \mathsf{AdvPRP}^{\mathsf{leaf}}_{\mathcal{B}_{2,3}}\Bigr) \\
& + \rho_{\mathsf{CMA}} Q_{\mathsf{sig}} \Bigl(\mathsf{AdvPRP}^{\mathsf{PRG}_{\mathsf{root}}}_{\mathcal{B}_{1,1}}[1] \\
& \qquad\qquad + \tau\Bigl(\lceil \log(L) - 1 \rceil \mathsf{AdvPRP}^{\mathsf{PRG}_{2\lambda}}_{\mathcal{B}_1}[1] + \mathsf{AdvPRP}^{\mathsf{leaf}}_{\mathcal{B}_{2,3}}\Bigr)\Bigr) \\
& + \frac{\rho_{\mathsf{CMA}}}{2^{2\lambda}} \Bigl(Q_{\mathsf{sig}}(2Q_1 + Q_{2,0} + Q_{2,1}) + (2\tau + 3)\binom{Q_{\mathsf{sig}}}{2} + \binom{Q_{2,0}}{2}\Bigr) \\
& + \rho_{\mathsf{CMA}} Q_{\mathsf{sig}} \left(\frac{Q_{\mathsf{sig}} + Q_{2,1} + Q_{2,2}}{2^{8\lambda+64}} + \frac{Q_{\mathsf{sig}} + Q_{2,2} + Q_{2,3}}{2^{3\lambda+64}}\right) \\
& + \rho_{\mathsf{CMA}} \Biggl(Q_{\mathsf{sig}} 2^{-\lambda} + \lambda\Bigl(Q_{\mathsf{sig}}Q_5 + 2n_{\mathsf{mult}}Q_{\mathsf{sig}}^2\Bigr)2^{-(128+\lambda)} \\
& \qquad\qquad + \frac{8(Q_5 + n_{\mathsf{mult}}) + 4}{2^\lambda}\Biggr).
\end{aligned}
\]

where

\[
\rho_{\mathsf{CMA}} = e^{Q_{\mathsf{sig}}\bigl(2\beta^2_{\mathsf{root}} + 4(1+\tau)\lceil \log(L)-1 \rceil \beta^2 + (1+\tau)a^2_{\mathsf{leaf}}\bigr)/2^{128}}
\]

is bounded by 2 for all proposed parameter sets, covering both \(\mathsf{FAEST}\) and \(\mathsf{FAEST\text{-}EM}\) via the variant-dependent \(a_{\mathsf{leaf}}\) and \(\mathsf{AdvPRP}^{\mathsf{leaf}}\) from Lemma 10.24. Note that the final +4 constant in the overall bound accounts for four remaining \(2^{-\lambda}\) terms, one from the \(\mathsf{G}_6\) bound, one from the \(\mathsf{G}_{10}\) abort, one to absorb the challenger’s verification queries in \(\mathsf{G}_{11}\), and the event \(M_{\max} \ge K\) in \(\mathsf{G}_{11}\).

At this point, we reduce to EUF-KO security. Formally, game \(\mathsf{G}_{11}\) still programs the random oracle, and thus does not fit into the EUF-KO experiment (which itself provides access to the random oracles and verifies EUF-KO w.r.t. its own oracles). We explain how to bridge this formal gap. After the changes in games \(\mathsf{G}_1\) through \(\mathsf{G}_{11}\), the reduction in \(\mathsf{G}_{11}\) always simulates signing oracle queries and aborts if the adversary guessed a programmed query beforehand or finds a collision, or if any query to \(\mathsf{H}_5\) hits a programmed point. Thus, we can define an alternative adversary \(\mathcal{A}'\) playing game a modified game \(\mathsf{G}'_{11}\) as follows. By definition, \(\mathcal{A}'\) never queries \(\mathcal{O}_{\mathsf{sig}}\) and instead runs signature simulation and programming of the random oracle queries “in its head” (including the abort conditions, which are verifiable from the queries alone, hence by \(\mathcal{A}'\)). By construction, \(\mathcal{A}'\) never makes queries to real programmed random oracle inputs. As a consequence, \(\mathsf{G}'_{11}\) does not (need to) program its random oracles nor does it need to answer any signature queries. Apart from the preimage-boundedness check on \(\mathsf{H}_4\) in \(\mathsf{G}_{10}\), the probability that \(\mathsf{G}_{11}\) with \(\mathcal{A}\) outputs 1 is identical to the probability that \(\mathsf{G}'_{11}\) with \(\mathcal{A}'\) outputs 1. Since that check need not be efficient, \(\mathcal{A}'\) simply omits it, which can only increase its success probability. Thus, from \(\mathsf{G}'_{11}\) a direct reduction to EUF-KO security is possible at this point, and we have \(\Pr[\mathsf{G}_{11} = 1] \le \Pr[\mathsf{G}'_{11} = 1] \le \mathsf{AdvEUFKO}^{\mathsf{FAEST}}_{\mathcal{A}'}\). Before the final verification, the EUF-KO

<!-- PDF page 121 -->

adversary \(\mathcal{A}'\) makes at most \(Q_0 + Q_{\mathsf{sig}}\) queries to \(\mathsf{H}_0\) for \(\mathsf{FAEST}\) (and \(Q_0\) for \(\mathsf{FAEST\text{-}EM}\)), \(Q_1 + (\tau+1)Q_{\mathsf{sig}}\) queries to \(\mathsf{H}_1\), \(Q_{2,0} + Q_{\mathsf{sig}}\) queries to \(\mathsf{H}_2^0\), \(Q_{2,i}\) queries to \(\mathsf{H}_2^i\) for \(i \in [1..4)\), and \(Q_4 + Q_{\mathsf{sig}}\) queries to \(\mathsf{H}_4\). It also performs at most \(Q_5 + n_{\mathsf{mult}}Q_{\mathsf{sig}}\) evaluations of the fixed public function \(\mathsf{H}_5\). \(\square\)

Now, we consider the deterministic version of FAEST and prove how its reduction from EUF-CMA to EUF-KO works. The proof of Theorem 10.42 breaks down in \(\mathsf{G}_2\) where we reduce to the pseudorandomness of \(\mathsf{H}_3\) based on the uniformity of \(\rho\). This does not work if \(\rho\) is public and fixed. To salvage the proof, we rely on the randomness of \(\mathsf{sk}\) and a stronger assumption on \(\mathsf{H}_3\), namely, that \(\mathsf{sk}\) can serve as a PRF secret even when \(\mathsf{pk}\) is known to the distinguisher. For simplicity, we model \(\mathsf{H}_3\) as a random oracle.<sup>25</sup> Observe that until \(\mathcal{A}\) queries \(\mathsf{H}_3\) on input \(\mathsf{sk}\Vert\mu\Vert 0^\lambda\), programming \(\mathsf{H}_3(\mathsf{sk}\Vert\mu\Vert 0^\lambda)\) to provide a uniformly random output as done in Game \(\mathsf{G}_2\) still works. We argue that we can w.l.o.g. assume that \(\mathcal{A}\) does not query \(\mathsf{H}_3\) at such a point. For this, we replace \(\mathcal{A}\) with an adversary \(\mathcal{A}'\) which acts as follows: It internally runs \(\mathcal{A}\). However, for each query \(\widehat{\mathsf{sk}}\Vert\mu\Vert 0^\lambda\) to \(\mathsf{H}_3\) it checks if \(\widehat{\mathsf{sk}}\) is a valid secret key for \(\mathsf{pk}\), i.e. if \(\mathbf{y} = \mathsf{OWF}_{\mathbf{x}}(\widehat{\mathsf{sk}})\) and \(\widehat{\mathsf{sk}}[0]\widehat{\mathsf{sk}}[1] = 0\) where \(\mathsf{pk} := (\mathbf{x}, \mathbf{y})\). For any query \(\widehat{\mathsf{sk}}\Vert\mu\Vert 0^\lambda\) where \(\widehat{\mathsf{sk}}\) is not a valid secret key for \(\mathsf{pk}\), \(\mathcal{A}'\) implements \(\mathsf{H}_3\) honestly (i.e., returns randomness). However, if the first such secret key is queried by \(\mathcal{A}\) to \(\mathsf{H}_3\), then \(\mathcal{A}'\) uses \(\widehat{\mathsf{sk}}\) to sign a random message (that was not signed by \(\mathcal{O}_{\mathsf{sig}}\) previously) and outputs it as a forgery to the security game.

Computationally, the overhead of \(\mathcal{A}'\) is small, i.e. \(t_{\mathcal{A}'} \approx t_{\mathcal{A}}\) as it only additionally runs \(\mathsf{FAEST}.\mathsf{Sign}\), and it only requires additional queries to the random oracles \(\mathsf{H}_0\), \(\mathsf{H}_1\), \(\mathsf{H}_2^0, \mathsf{H}_2^1, \mathsf{H}_2^2, \mathsf{H}_2^3\), \(\mathsf{H}_4\), and \(\mathsf{H}_5\) proportional to one execution of \(\mathsf{FAEST}.\mathsf{Sign}\). Moreover, the input distribution to \(\mathcal{A}\) does not change. If \(\mathcal{A}\) queries \(\mathsf{H}_3\) using a valid secret key, then \(\mathcal{A}'\) uses that key to sign a fresh message and obtains a forgery whenever signing succeeds. On all other executions relevant to the bound, \(\mathcal{A}\) makes no valid-secret-key query to \(\mathsf{H}_3\), and we can apply the same hybrid steps as in the proof of Theorem 10.42.

**Corollary 10.43 (Deterministic \(\mathsf{FAEST}\) is \(\mathsf{EUF\text{-}CMA}\) secure).** Let \(\rho := 0^\lambda\). Let \(\mathsf{H}_0, \mathsf{H}_1, \mathsf{H}_2^0, \mathsf{H}_2^1, \mathsf{H}_2^2\), \(\mathsf{H}_2^3, \mathsf{H}_3, \mathsf{H}_4\) and \(\mathsf{H}_5\) be modeled as random oracles. Then for any PPT adversary \(\mathcal{A}\) which makes \(Q_{\mathsf{sig}} \le 2^{64}\) queries to \(\mathcal{O}_{\mathsf{sig}}\) and \(Q_0, Q_1, Q_{2,0}, Q_{2,1}, Q_{2,2}, Q_{2,3}, Q_3\), \(Q_4\) and \(Q_5\) queries to \(\mathsf{H}_0, \mathsf{H}_1, \mathsf{H}_2^0, \mathsf{H}_2^1\), \(\mathsf{H}_2^2, \mathsf{H}_2^3, \mathsf{H}_3\), \(\mathsf{H}_4\) and \(\mathsf{H}_5\) respectively, there is a PPT adversary \(\mathcal{A}'\) with almost the same running time and a PPT EUF-KO adversary \(\mathcal{A}''\), whose query bounds, after the one additional honest signing attempt, are \(Q_0' = Q_0 + 1\) for \(\mathsf{FAEST}\) and \(Q_0' = Q_0\) for \(\mathsf{FAEST\text{-}EM}\), \(Q_1' = Q_1 + \tau + 1\), \(Q_{2,0}' = Q_{2,0} + 1\), \(Q_{2,1}' = Q_{2,1} + 1\), \(Q_{2,2}' = Q_{2,2} + 1\), \(Q_{2,3}' = Q_{2,3} + 2^{32}\), \(Q_3' = Q_3 + 1\), \(Q_4' = Q_4 + 1\), and \(Q_5' = Q_5 + 2n_{\mathsf{mult}}\), such that

\[
\begin{aligned}
\mathsf{AdvEUFCMA}^{\mathsf{FAEST}}_{\mathcal{A}}[Q_{\mathsf{sig}}] &\le 2 \cdot \mathsf{AdvEUFKO}^{\mathsf{FAEST}}_{\mathcal{A}''} \\
&\quad + 2 \cdot Q_{\mathsf{sig}} \cdot \Big( \mathsf{AdvPRP}^{\mathsf{PRG}_{\mathsf{root}}}[1] + \lceil \log(L) - 1 \rceil \mathsf{AdvPRP}^{\mathsf{PRG}_{2\lambda}}[1] + \mathsf{AdvPRP}^{\mathsf{leaf}}_{\mathcal{B}_{2,3}} \Big) \\
&\quad + 2 \cdot Q_{\mathsf{sig}} \cdot \Big( \mathsf{AdvPRP}^{\mathsf{PRG}_{\mathsf{root}}}_{\mathcal{B}_{1,1}}[1] + \tau \cdot \Big( \lceil \log(L) - 1 \rceil \cdot \mathsf{AdvPRP}^{\mathsf{PRG}_{2\lambda}}_{\mathcal{B}_1}[1] + \mathsf{AdvPRP}^{\mathsf{leaf}}_{\mathcal{B}_{2,3}} \Big) \Big) \\
&\quad + 2 \cdot \frac{Q_{\mathsf{sig}}(2Q_1' + Q_{2,0}' + Q_{2,1}') + (2\tau + 3)\binom{Q_{\mathsf{sig}}}{2} + \binom{Q_{2,0}'}{2}}{2^{2\lambda}} \\
&\quad + 2 \cdot Q_{\mathsf{sig}} \Big( \frac{Q_{\mathsf{sig}} + Q_{2,1}' + Q_{2,2}'}{2^{8\lambda+64}} + \frac{Q_{\mathsf{sig}} + Q_{2,2}' + Q_{2,3}'}{2^{3\lambda+64}} \Big) \\
&\quad + 2Q_{\mathsf{sig}} 2^{-\lambda} + 2\lambda \big( Q_{\mathsf{sig}} Q_5' + 2n_{\mathsf{mult}} Q_{\mathsf{sig}}^2 \big) 2^{-(128+\lambda)} {+} 2 \cdot \frac{8(Q_5' + n_{\mathsf{mult}}) + 4}{2^{\lambda}} \\
&\quad + \varepsilon_{\mathsf{sign\text{-}}\bot}(\mathcal{A})
\end{aligned}
\]

<sup>25</sup>It is possible to rely on a standard-model assumption with a slightly more complex proof. But we already use random oracles in several places.

<!-- PDF page 122 -->

where \(\mathsf{AdvPRP}^{\mathsf{leaf}}\) denotes the variant-dependent leaf advantage defined in Lemma 10.24, so the bound covers both \(\mathsf{FAEST}\) and \(\mathsf{FAEST\text{-}EM}\), and \(\varepsilon_{\mathsf{sign\text{-}}\bot}(\mathcal{A})\) is the signing completeness error from producing a forgery if \(\mathcal{A}\) queries the secret key. The EUF-KO adversary \(\mathcal{A}''\) additionally makes the signing-simulation queries listed at the end of the proof of Theorem 10.42, with each unprimed count there replaced by its primed counterpart here.

### 10.11 QROM proof (NEW)

Here, we recall a minimal amount of notation relating to the compressed oracle technique [Zha19, CFHL21]. We identify \(D \in (\mathcal{Y} \cup \{\bot\})^{\mathcal{X}}\) with a partial function from \(\mathcal{X}\) to \(\mathcal{Y}\), where \(D(x) = \bot\) indicates that \(D(x)\) is undefined. We write \(D[x \mapsto u]\) for the partial function that maps \(x\) to \(u\) and \(x'\) to \(D(x')\) for all \(x' \neq x\). We say that a predicate \(\mathsf{P}\) on \((\mathcal{Y} \cup \{\bot\})^{\mathcal{X}}\) has \(q_{\mathsf{P}}\)-local witnesses if for all \(D \in (\mathcal{Y} \cup \{\bot\})^{\mathcal{X}}\) with \(\mathsf{P}(D) = 1\) there exists a tuple \(z = (x_1, \ldots, x_i) \in \mathcal{X}^i\) for \(i \le q_{\mathsf{P}}\) such that for all \(D' \in (\mathcal{Y} \cup \{\bot\})^{\mathcal{X}}\) that agree with \(D\) on \(z\), i.e., \(D'(x_j) = D(x_j)\) for \(j = 1, \ldots, i\), it holds that \(\mathsf{P}(D') = 1\). We denote the validity of a witness \(z\) for a predicate \(\mathsf{P}\) and a (partial) function \(D\) as \(\langle z, \mathsf{P}, D \rangle\).

Furthermore we define \(\lvert D \rvert = \lvert \{x \in \mathcal{X} \vert D(x) \neq \bot\} \rvert\).

We recall a lemma for QROM query bounds from [AHJ<sup>+</sup>23].

**Lemma 10.44 (Special case of Lemma 1 in [AHJ<sup>+</sup>23]).** Let \(\mathsf{H} : \mathcal{X} \to \mathcal{Y}\) be a random oracle and let \(\mathsf{P} : (\mathcal{Y} \cup \{\bot\})^{\mathcal{X}} \to \{0, 1\}\) be a predicate with \(q_{\mathsf{P}}\)-local witnesses. Let further \(\mathcal{A}^{\mathsf{H}}\) be a QROM algorithm making at most \(q\) quantum queries to \(\mathsf{H}\) and outputs a candidate witness \(z\) for \(\mathsf{P}\). Then

\[
\sqrt{\Pr_{z \leftarrow \mathcal{A}^{\mathsf{H}}}[\langle z, \mathsf{P}, \mathsf{H} \rangle]} \le \sum_{k=1}^{q+q_{\mathsf{P}}} \sqrt{10 \max_{\substack{x, D: \\ \lvert D \rvert \le k, \neg \mathsf{P}(D)}} \Pr_{u \leftarrow \mathcal{Y}}[\mathsf{P}(D[x \mapsto u])]}. \tag{16}
\]

Here the maximum is taken over \(x \in \mathcal{X}\) and \(D \in (\mathcal{Y} \cup \{\bot\})^{\mathcal{X}}\).

We now present the techniques that facilitate a proof of tight \(\mathsf{EUF\text{-}CMA}\)-security of VOLEitH-based Fiat-Shamir signatures. We will organize the proof along 3 challenges that arise in this security proof, and present the tools we develop to solve them. We describe general versions of the tools in Section 10.11.1 to 10.11.3. Lemmas tailored to \(\mathsf{FAEST}\) and the its full QROM security proof for \(\mathsf{FAEST}\) can be found in Section 10.11.4 to 10.11.12.

#### 10.11.1 Challenge 1: No Tight Generic Reduction for Fiat-Shamir

In the ROM, there is a security property of a public-coin interactive proof system (IP) IP that reduces tightly to the soundness of its Fiat-Shamir transformation \(\mathsf{FS}[\mathrm{IP}]\): State-Restoration Soundness. This flavor of soundness is essentially just an interactive model of ROM security for \(\mathsf{FS}[\mathrm{IP}]\). This is, unfortunately, unlikely to have any reasonable analogue in the QROM: the interaction for IP is *classical* (i.e., non-quantum) and the quantum-accessible random oracle is quantum. Any plausible generalization of the reduction would thus require techniques involving quantum measurement leading to unacceptable reduction losses.

One way around this problem would be to avoid a reduction proof altogether by exploiting a purely statistical property of the underlying IP, like round-by-round (RBR) soundness. For a large class of digital signature scheme (DSS) constructions that includes \(\mathsf{FAEST}\), this poses a problem: The natural IP \(\mathrm{IP}_0\) that yields the DSS upon Fiat-Shamir transformation is still in the (Q)ROM, and can thus not be RBR-sound. The culprit here are hash-based commitments modeled in the (Q)ROM. For efficiency, they are usually not statistically-binding, e.g., when tree commitments are used, like \(\mathsf{BAVC}\) presented in Section 5.2.

<!-- PDF page 123 -->

A somewhat counterintuitive but conceptually simple solution to this problem is to reconceptualize the DSS as a (non-standard) FS transformation of a different IP IP, by viewing every QRO call as a Fiat-Shamir hash, including the ones for generating commitments. Whenever \(\mathrm{IP}_0\) has a *classical* “straightline extractor” that extracts a for the *honest* prover given a list of its RO queries, IP must have RBR soundness<sup>26</sup>.

We now give a toy example of a signature scheme to illustrate the technique (see Section 10.11.6 for the case of \(\mathsf{FAEST}\)). On a high level, the IP \(\mathrm{IP}_0\) underlying any VOLEitH and MPCitH signature schemes work as follows:

1. Create a secret sharing of the private key \(\mathsf{sk}\) into shares \(s_0, \ldots, s_{L-1}\).
2. Commit to the shares in a way that allows opening certain subsets of them, producing a commitment \(\mathsf{com}\)
3. Create a proof \(\tilde{\pi}\) that the secret-shared \(\mathsf{sk}\) is valid for the public key \(\mathsf{pk}\), that can be verified using certain subsets of the shares \(s_i\)
4. Send \((\mathsf{com}, \tilde{\pi})\) to the Verifier and receive challenge \(\mathsf{chall} \subset [L]\).
5. Open \((s_i)_{i \in \mathsf{chall}}\)

In general, there might be additional rounds of interaction, e.g., to sample keys for universal hash functions as in \(\mathsf{FAEST}\). For now, consider the simplest case where \(\mathsf{com} = (\mathsf{com}_0, \ldots, \mathsf{com}_{L-1})\), \(\mathsf{com}_i = \mathsf{H}_1(s_i, r_i)\) is a hash-based commitment to \(s_i\) using a hash function \(\mathsf{H}_1\) modeled as a RO, and \(\mathsf{chall}\) is the only verifier message. The Fiat-Shamir DSS based on this IP then computes \(\mathsf{chall} = \mathsf{H}_2(\mathsf{pk}, \mathsf{msg}, \mathsf{com}, \tilde{\pi})\). If we are only interested in soundness<sup>27</sup>, we can replace all calls to \(\mathsf{H}_1\) by a round of interaction with the verifier, i.e., Line 2 above is replaced with

2.’ For \(i = 0, \ldots, L-1\), sample \(r_i\). Send \((s_i, r_i)_{i \in [L]}\) to the verifier and receive challenge \((\mathsf{com}_i)_{i \in [L]}\).

This defines a 2-challenge IP IP. We now consider a non-standard variant of the Fiat-Shamir transformation where the first challenge is derived using parallel application of the RO \(\mathsf{H}_1\). This transformation recovers the original DSS.

For more efficient commitments like \(\mathsf{BAVC}\) used in \(\mathsf{FAEST}\), more rounds have to be added as some of the RO queries need to happen sequentially, which requires replacing them with sequential rounds of interaction.

#### 10.11.2 Challenge 2: Proving Tight Soundness of Fiat-Shamir from RBR Soundness

After re-conceptualizing a DSS as the FS transformation of a RBR-sound IP, we face the next challenge: To the best of our knowledge, there is no theorem available in the literature tightly proving the soundness of the FS transformation of a RBR-sound IP. Fortunately, the framework for proving query complexity bounds in the QROM presented in [CFHL21] was used for a similar problem before [AHJ<sup>+</sup>23], and provides the necessary technical tool. In this section, we use this tool to prove soundness of the FS transformation of a RBR-sound IP.

We begin by formalizing the necessary properties of the non-standard FS transformation from Section 10.11.1. We define two properties of RO-based functions that make them fit for deriving challenges in a Fiat-Shamir transformation.

**Definition 10.45.** A function \(f^{\mathsf{H}} : \mathcal{X} \to \mathcal{Y}\) that can be computed using \(L\) queries to another function \(\mathsf{H} : \mathcal{X}' \to \mathcal{Y}'\) is collision resistance preserving, if the following holds. For all \(x_0, x_1 \in \mathcal{X}\) such that \(x_0 \neq x_1\) and \(f^{\mathsf{H}}(x_0) = f^{\mathsf{H}}(x_1)\) there are \(x_0', x_1' \in \mathcal{X}'\) such that \(x_0' \neq x_1'\) and

<sup>26</sup>In this generality, there might be some freedom in how to define the verifier of IP, so the claim here is to be understood as the existence of a Verifier for IP such that it has RBR soundness

<sup>27</sup>and if we in particular are fine with having no chance of any flavor of zero knowledge

<!-- PDF page 124 -->

1. \(\mathsf{H}\) is queried on input \(x_i'\) when \(f^{\mathsf{H}}(x_i)\) is computed for \(i \in \{0, 1\}\).
2. \(\mathsf{H}(x_0') = \mathsf{H}(x_1')\).

For an input \(x\), let \(\mathsf{Qry}(f^{\mathsf{H}}, x)\) denote the ordered list of oracle inputs queried in the deterministic evaluation of \(f^{\mathsf{H}}(x)\). The function is sensitive if

1. \(\lvert \{f^{\mathsf{H}_{x' \mapsto u}}(x) \vert u \in \mathcal{Y}'\} \rvert \in \{1, \lvert \mathcal{Y}' \rvert\}\) (SN1) and
2. \(\mathsf{Qry}(f^{\mathsf{H}}, x) = \mathsf{Qry}(f^{\mathsf{H}}, x') \quad \Longrightarrow \quad x = x'\). (SN2)

Note that \(f^{\mathsf{H}}(x_0, x_1, \ldots, x_{L-1}) = (\mathsf{H}(x_0), \mathsf{H}(x_1), \ldots, \mathsf{H}(x_{L-1}))\) has both properties. We go on to state and prove the main theorem of this section. For ease of presentation, we formulate the theorem for the FS transformation for proofs, rather than signatures, and denote problem instances by \(\mathsf{inst}\) instead of \(\mathsf{pk}\).

**Theorem 10.46 (RBR Soundness of \(\mathrm{IP}\) \(\Rightarrow\) Soundness of \(\mathsf{FS}[\mathrm{IP}]\)).** Let \(\mathrm{IP}\) be an IP with \(\ell\) challenges \((\mathsf{chall}_i)_{i \in [\ell]}\). Let \(S \subset [\ell]\), \(\lvert S \rvert = \ell_1\), such that \(\mathrm{IP}\) is RBR sound with RBR soundness error 0 for challenges \(\mathsf{chall}_i\) where \(i \in S\), and RBR soundness error \(\varepsilon\) else. Let \(f^{\mathsf{H}_1}\) be a collision-resistance-preserving and sensitive function making \(L\) queries to \(\mathsf{H}_1\), and let \(\mathsf{FS}[\mathrm{IP}]\) be the Fiat-Shamir transformation of \(\mathrm{IP}\) where challenges \(\mathsf{chall}_i\) for in \(i \in S\) are derived using \(f^{\mathsf{H}_1}\), and challenges \(\mathsf{chall}_i\) are derived using \(\mathsf{H}_2^i\) for \(i \notin S\). Denote by \(\mathsf{H}_2 = (\mathsf{H}_2^i)_{i \in [\ell] \setminus S}\) an oracle that allows querying any of the \(\mathsf{H}_2^i\). For any static QROM adversary \(\mathcal{A}^{\mathsf{H}_1, \mathsf{H}_2}\) against \(\mathsf{FS}[\mathrm{IP}]\) that makes a total of \(\tilde{Q}\) quantum queries to its oracles,

\[
\mathsf{AdvSnd}^{\mathsf{FS}[\mathrm{IP}]}_{\mathcal{A}} \le 30 \cdot Q^3 \cdot 2^{-l_{\mathrm{out}}} + 10 \cdot Q^2 \cdot \varepsilon
\]

where \(l_{\mathrm{out}}\) is the output length of \(\mathsf{H}_1\) and \(\mathsf{H}_2^i\) and \(Q = \tilde{Q} + 2\ell + 2(L-1)\ell_1\)

*Proof.* We instantiate the random oracles via domain separation of a random oracle \(\mathsf{H}\) with sufficiently large output length for this proof, by setting \(\mathsf{H}_i^j = \mathsf{H}(i \Vert j \Vert \cdot)\) truncated to the correct output length, with appropriate encoding of the number prefixes, where \(\mathsf{H}_1^0 := \mathsf{H}_1\). For ease of notation, we define \(f_i^{\mathsf{H}}\) as the function used to derive \(\mathsf{chall}_i\). Let \(T^{\mathrm{IP}}\) be the set of transcripts for IP.

To use Lemma 10.44, we define the following predicate on pairs of partial transcripts \(\mathsf{trc} = (\mathsf{pmsg}_1, \mathsf{chall}_1, \ldots, \mathsf{chall}_i)\),

\[
\begin{aligned}
\mathrm{pred}_{\mathsf{inst},\mathsf{H}}(\mathsf{trc}) = {} & \mathsf{RBRState}(\mathsf{inst}, \mathsf{trc}) \wedge \neg \mathsf{RBRState}(\mathsf{inst}, \mathsf{trc}_{i-1}) \\
& \wedge \Big( \forall j = 1, \ldots, i : \mathsf{chall}_j = f_j^{\mathsf{H}}(\mathsf{chall}_{j-1} \Vert \mathsf{pmsg}_j) \Big) .
\end{aligned}
\]

Here we have defined the truncation \(\mathsf{trc}_{i-1} = (\mathsf{pmsg}_1, \mathsf{chall}_1, \ldots, \mathsf{chall}_{i-1})\) and set \(\mathsf{chall}_0 = \iota\), the empty string. If \(\mathrm{pred}_{\mathsf{inst},\mathsf{H}}(\mathsf{trc})\), we say \((\mathsf{trc})\) is *bad* for \(\mathsf{H}\). We further define a predicate \(\mathsf{P} : (\mathcal{Y} \cup \{\bot\})^{\mathcal{X}} \to \{0, 1\}\) by \(\mathsf{P}(D) :\Leftrightarrow\) there exists bad \((\mathsf{trc})\) for \(D\). \(\mathsf{P}\) has \((\ell + \ell_1 \cdot (L-1))\)-local witnesses, as

the list of random oracle inputs queried when evaluating \(\mathrm{pred}_{\mathsf{inst},\mathsf{H}}(\mathsf{trc})\) is a witness if \(\mathrm{pred}_{\mathsf{inst},\mathsf{H}}(\mathsf{trc})\). We call \(i\) the length of the witness. In the following we denote by \(D_i^j\) the partial functions obtained in the same way as \(\mathsf{H}_i^j\) are obtained from \(\mathsf{H}\). We also define the collision predicate \(\mathsf{P}_C\) by setting \(\mathsf{P}_C(D)\) iff there exist inputs \(x \neq x'\) and indices \(i, j\) such that \(D_i^j(x) = D_i^j(x') \neq \bot\). The collision predicate clearly has 2-local witnesses. We construct algorithm \(\mathcal{B}^{\mathsf{H}}\) as follows. \(\mathcal{B}^{\mathsf{H}}\) runs \(\pi \leftarrow \mathcal{A}^{\mathsf{H}}\) and recomputes the challenges. Denote the completed transcript by \(\mathsf{trc}\). If there exists \(i\) such that \(\mathsf{RBRState}(\mathsf{inst}, \mathsf{trc}_i)\) and \(\neg \mathsf{RBRState}(\mathsf{inst}, \mathsf{trc}_{i-1})\), output the predicate witness \(z\), else, output \(\bot\). By RBR soundness we have

\[
\Pr_{\pi \leftarrow \mathcal{A}^{\mathsf{H}}(\mathsf{inst})}[\text{verifier accepts } \pi] \le \Pr_{z \leftarrow \mathcal{B}^{\mathsf{H}}}[\langle z, \mathsf{P}, \mathsf{H} \rangle] \le \Pr_{z \leftarrow \mathcal{B}^{\mathsf{H}}}[\langle z, \mathsf{P} \vee \mathsf{P}_C, \mathsf{H} \rangle].
\]

<!-- PDF page 125 -->

We now aim to bound the quantity

\[
\max_{\substack{x, D: \\ \lvert D \rvert \le k, \neg \mathsf{P}'(D)}} \Pr_{u \leftarrow \mathcal{Y}}[\mathsf{P}'(D[x \mapsto u])]
\]

for \(\mathsf{P}' = \mathsf{P} \vee \mathsf{P}_C\). In the following, we omit the domain of the maximum. Here, \(D\) is a partial function with the same domain and range as \(\mathsf{H}\). We distinguish different cases depending on which domain \(x\) is from. We derive bound assuming the query does not derive the last challenge. If it derives the last challenge, the bounds also hold as a strict subset of the options for making the database go bad exist in this case.

1. \(x\) is in the domain of \(\mathsf{H}_1\). As the RBR soundness error of the challenges in whose derivation \(\mathsf{H}_1\) is involved in is 0, so there are two ways to fulfill \(\mathsf{P}'(D[x \mapsto u])\), i) if a collision occurs, i.e., \(\exists x' : D_1^0(x) = D_1^0(x') \neq \bot\), or ii) if there exists \(x, y\) such that \(f^{D_1^0[x \mapsto u]}(x) = y\) and \(y\) is the challenge part of some \(x'\) such that \(\exists j : D_2^j(x') \neq \bot\), or \(f^{D_1^0}(x') \neq \bot\) . By the sensitivity of \(f\), we have

    \[
    \Pr_{u \leftarrow \mathcal{Y}}[\mathsf{P}'(D[x \mapsto u])] \le 3 \lvert D \rvert 2^{-l_{\mathrm{out}}} .
    \]

2. \(x\) is in the domain of \(\mathsf{H}_2^j\) for some \(j\). For \(D\) with \(\neg \mathsf{P}'(D)\), there are 3 ways to fulfill \(\mathsf{P}'(D[x \mapsto u])\). The first option is that there exists \(x'\) in the domain of \(\mathsf{H}_2^j\), \(x' \neq x\) such that \(D(x') = u\) (i.e. a new collision has formed). The second option is that a new witness of length \(i' > i\) for \(\mathsf{P}\) is completed. In this case, there exists \(\mathsf{pmsg}_{i+1}\) such that \(f_{i+1}(u \Vert \mathsf{pmsg}_{i+1}) \neq \bot\). The third option is that a new witness of length \(i\) for \(\mathsf{P}\) is completed. In this case, it is necessary that there exists a partial witness (which is unique by \(\neg \mathsf{P}_C(D)\) and the collision-resistance-preservingness of \(f\))
    with the following properties. Let \(\mathsf{chall}_{i-1} = f_{i-1}^D(z_{\mathrm{last}})\), where \(z_{\mathrm{last}}\) is the last entry of \(z\), let \(\mathsf{trc}\) be the transcript obtained from \(z\), and let \(\mathsf{trc}_{i-2}\) be its truncation to the second-to-last challenge. Then

    (a) \(z\) is consistent, i.e., recomputing the \(\mathsf{chall}_i\) that appear in the entries of \(z\) using \(D\) succeeds

    (b) \(\mathsf{RBRState}(\mathsf{inst}, \mathsf{trc}_{i-2}) = 0\)

    (c) there exists \(\mathsf{pmsg}_i\) such that \(x = 2 \Vert i \Vert \mathsf{chall}_{i-1} \Vert \mathsf{pmsg}_i\) and \(\mathsf{RBRState}(\mathsf{inst}, (\mathsf{pmsg}_1, \mathsf{chall}_1, \ldots, \mathsf{pmsg}_i, u)) = 1\).

    In summary, we have

    \[
    \Pr_{u \leftarrow \mathcal{Y}}[\mathsf{P}'(D[x \mapsto u])] \le 2 \lvert D \rvert \cdot 2^{-l_{\mathrm{out}}} + \varepsilon.
    \]

    where the term \(2 \lvert D \rvert \cdot 2^{-l_{\mathrm{out}}}\) is from the first and second option, we have used RBR soundness to bound
    the probability

    \[
    \Pr_{u \leftarrow \mathcal{Y}}[\mathsf{RBRState}(\mathsf{inst}, (\mathsf{pmsg}_1, \mathsf{chall}_1, \ldots, \mathsf{pmsg}_i, u))] \le \varepsilon.
    \]

In conclusion, we have

\[
\max \Pr_{u \leftarrow \mathcal{Y}}[\mathsf{P}'(D[x \mapsto u])] \le \max \Big( 3 \lvert D \rvert \cdot 2^{-l_{\mathrm{out}}}, 2 \lvert D \rvert \cdot 2^{-l_{\mathrm{out}}} + \varepsilon \Big) \le \frac{3\tilde{Q}}{2^{l_{\mathrm{out}}}} + \varepsilon := \delta.
\]

Using Equation (17), and applying Lemma 10.44 to the \((\tilde{Q} + \ell + (L-1)\ell_1)\)-query algorithm \(\mathcal{B}\), recalling that \(\mathsf{P}\) has \((\tilde{Q} + \ell + (L-1)\ell_1)\)-local witnesses,

we obtain for any invalid instance \(\mathsf{inst} \notin \mathcal{L}\),

<!-- PDF page 126 -->

\[
\begin{aligned}
& \Pr_{\pi \leftarrow \mathcal{A}^{\mathsf{H}_1, \mathsf{H}_2}(\mathsf{inst})}[\mathcal{V}_{\mathsf{FS}[\mathrm{IP}]}(\mathsf{inst}, \pi) = 1] \\
& \le \left( \sum_{k=1}^{\tilde{Q}+2\ell+2(L-1)\ell_1} \sqrt{10 \max \Pr_{u \leftarrow \mathcal{Y}}[\mathsf{P}(D[x \mapsto u])]} \right)^{2} \le \left( \sum_{k=1}^{\tilde{Q}+2\ell+2(L-1)\ell_1} \sqrt{10\delta} \right)^{2} \\
& = 10(\tilde{Q} + 2\ell + 2(L-1)\ell_1)^2 \delta \\
& = 30(\tilde{Q} + 2\ell + 2(L-1)\ell_1)^3 2^{-l_{\mathrm{out}}} + 10(\tilde{Q} + 2\ell + 2(L-1)\ell_1)^2 \varepsilon.
\end{aligned}
\]

\(\square\)

#### 10.11.3 Challenge 3: Reprogramming a QRO at a Computationally Unpredictable Input

The third challenge arises when upgrading \(\mathsf{EUF\text{-}KO}\) security to \(\mathsf{EUF\text{-}CMA}\) security. For FS signatures, reductions of breaking \(\mathsf{EUF\text{-}KO}\) to breaking \(\mathsf{EUF\text{-}CMA}\) are based on the following rough strategy. The IP underlying the FS DSS has some form of simulability, usually honest-verifier zero knowledge (HVZK). In the following, we assume the IP has HVZK. To show that an adversary with access to a signing oracle can be simulated without using the private key, simulated proofs are generated using the HVZK simulator. The random oracle(s) are then re-programmed to be consistent with the simulated proofs being honest signatures. This needs to happen adaptively – the outputs to be re-programmed are only revealed to the reduction once a query to the signing oracle is made. To show that this re-programming is indistinguishable, it is a necessary ingredient to show that it is hard to predict the inputs where the RO will be re-programmed, and thus the adversary will not have queried these inputs in advance. In the QROM, this step is facilitated by the adaptive reprogramming lemma (also known as resampling lemma) [GHHM21]. Here, it is exploited that the inputs where the re-programming happens are *statistically* unpredictable in the sense that they have min-entropy conditioned on the adversary’s view.

In the corresponding step in the ROM security proof of \(\mathsf{FAEST}\), however, it is used that the \(\mathsf{BAVC}\) commitment in a \(\mathsf{FAEST}\) signature is *computationally* unpredictable. The reduction is to an unpredictability game where the adversary has to output a list of guesses, and wins if the commitment generated by the challenger is in the list. Such an argument cannot be generalized to the QROM setting using the techniques of [GHHM21] directly. It is natural to instantiate the QRO using a compressed oracle for the reduction, but to reduce to the list-unpredictability game a quantum measurement needs to be performed.

We chose a different way to solve this problem. To retain as much tightness as possible, while also achieving some modularity in the security proof, we define quantum-list unpredictability, where only a two-outcome measurement is performed. This two-outcome measurement checks whether the commitment generated by the challenger is in a quantum register the adversary has submitted. Quantum-list unpredictability is a clean security property that can be evaluated for any cryptographic algorithm (not just commitments), and it facilitates a tight bound on the distinguishability between a security game and a hybrid that is aborted if a reprogrammed input was previously queried.

An additional advantage of this technique is, that a (small) multiplicative loss, like the one arising in proofs using Rényi-divergence arguments, need not be converted into an additive loss. This allows for better parameters. To facilitate this type of reduction, our definition of quantum-list unpredictability has a slightly more complicated syntax than it would appear necessary.

The natural definition of quantum-list unpredictability is as follows.

**Definition 10.47 (Quantum-List Unpredictability).** Let \(\mathcal{B}\) be an algorithm, possibly with access to one or more (Q)ROs. The quantum-list unpredictability game \(\mathsf{ExpQUnpred}^{\mathcal{B}}_{b,\mathcal{A}}\)

<!-- PDF page 127 -->

between an adversary \(\mathcal{A}\) (with access to the same oracles as \(\mathcal{B}\), if any) and a challenger is as follows.

1. \((L, \mathsf{inp}, \mathsf{state}) \leftarrow \mathcal{A}(1^\lambda)\), where \(L\) is a quantum register holding a (superposition of) list(s) \(\mathcal{L}_{\mathsf{com}}\) of guesses for the output of \(\mathcal{B}\).
2. \(C = (C_{\mathsf{pub}}, C_{\mathsf{aux}}) \leftarrow \mathcal{B}(\mathsf{inp})\).
3. Set \(b' = 1\). If \(b = 1\)

    (a) apply the binary measurement to \(L\) that tests membership of \(C_{\mathsf{pub}}\) in the list \(\mathcal{L}_{\mathsf{com}}\) the register \(L\) contains (in superposition) to obtain output \(b''\) (\(b'' = 1\) indicates “found”).

    (b) If \(b'' = 1\), set \(b' = 0\).

4. If \(b' = 1\), set \(b' \leftarrow \mathcal{A}(\mathsf{state}, L, C)\).
5. Output \(b'\)

We say \(\mathcal{B}\) is \((\gamma, \varepsilon)\)-quantum-list unpredictable if

\[
\Pr[\mathsf{ExpQUnpred}^{\mathcal{B}}_{0,\mathcal{A}} = 1] \le \gamma \left( \Pr[\mathsf{ExpQUnpred}^{\mathcal{B}}_{1,\mathcal{A}} = 1] + \varepsilon \right) .
\]

We prove the quantum-list unpredictability of \(\mathsf{VOLECommit}\) used in \(\mathsf{FAEST}\) in Section 10.11.11, using the adaptive reprogramming lemma from [GHHM21] and a gentle measurement argument to analyze the measurement in Line 3.a.

#### 10.11.4 QROM Security of \(\mathsf{FAEST}\)

Using these techniques, we obtain a \(\mathsf{EUF\text{-}CMA}\) security bound for \(\mathsf{FAEST}\) in the QROM providing meaningful concrete post-quantum security for \(\mathsf{FAEST}\).

The security bound we obtain has a multiplicative loss of \(\approx 8\) with respect to the PRG security of \(\mathsf{AES\text{-}CTR}\), and the additive loss terms are all at most a Grover’s search advantage larger than their counterparts in Theorems 10.29 and 10.30. See Corollary 10.54 for a bound for \(\mathsf{FAEST\text{-}EM}\).

#### 10.11.5 Proof Overview

In the following sections, we present a proof of \(\mathsf{EUF\text{-}CMA}\) security (**??**) in the quantum-accessible random oracle model. The proof follows the following strategy.

The strategy for reducing breaking \(\mathsf{EUF\text{-}CMA}\) to \(\mathsf{EUF\text{-}KO}\) (Theorem 10.53) is identical to that in the ROM proof. Whenever a random oracle needs to be reprogrammed to a fresh, random output at a location that has min-entropy given the adversary’s view, we use the adaptive reprogramming lemma (also called “resampling lemma”) [GHHM21]. When replacing \(\mathsf{chall}_1\) by a random value, however, the corresponding input to \(\mathsf{H}_1\) is only computationally unpredictable for the adversary. To exploit this computational unpredictability in a clean but tight way, we prove the unpredictability of the \(\mathsf{BAVC}\) commitments with “quantum guesses” (see Lemma 10.52).

For proving \(\mathsf{EUF\text{-}KO}\) security, we employ a lossy key argument to reduce from soundness of \(\mathsf{FAEST}\) as a non-interactive argument. This step is identical to the ROM reduction. We would then like to follow the same strategy as in the ROM reduction: switch to an interactive version of \(\mathsf{FAEST}\) and then exploit round-by-round (RBR) soundness. It is, however, unclear how to perform these two steps *separately* in the QROM: The equivalence of soundness of the Fiat-Shamir (FS) transformation of a given interactive proof system (IP) and its state restoration soundness seems to be unlikely in this setting, and the natural IP underlying \(\mathsf{FAEST}\) does not have RBR soundness without idealizing the \(\mathsf{BAVC}\) commitment. Instead we go one step further and formulate \(\mathsf{FAEST}\) as a (slightly non-standard) FS transformation of an IP with more rounds, interpreting every random oracle call, including the ones inside \(\mathsf{BAVC}.\mathsf{Commit}\) in \(\mathsf{FAEST}\) as a FS challenge generation. This way, we get to a RBR-sound IP in one step, as the commitments in the this IP are

<!-- PDF page 128 -->

the statistically-binding leaf commitments (with the tree commitment that comes on top interpreted as rounds of interaction). This facilitates a QROM reduction via compressed-oracle-based search bound techniques [CFHL21, AHJ<sup>+</sup>23] (Lemma 10.50).

#### 10.11.6 \(\mathsf{FAEST}\) as Non-Standard Fiat-Shamir Transformation of 7-Challenge IP (6-Challenge for \(\mathsf{FAEST\text{-}EM}\)).

We begin by formulating \(\mathsf{FAEST}\) as a slightly non-standard Fiat-Shamir transformation of a 7-challenge <span style="color:magenta">(6-challenge for \(\textcolor{magenta}{\mathsf{FAEST\text{-}EM}}\))</span> interactive proof system, \(\mathsf{FAEST}\text{-}\mathrm{IP}^+\). The 8 <span style="color:magenta">(7)</span> prover messages of this protocol are

1. \(\mathsf{pmsg}_{-3} = \mathsf{iv}^{\mathsf{pre}}\)
2. \(\mathsf{pmsg}_{-2} = \iota\), the empty string
3. \(\mathsf{pmsg}_{-1} = \mathsf{com}_{0,0} \Vert \mathsf{com}_{0,1} \Vert \ldots \mathsf{com}_{0,N_0-1} \Vert \mathsf{com}_{1,0} \Vert \ldots \mathsf{com}_{\tau-1,N_{\tau-1}-1}\) as produced by \(\mathsf{FAEST}.\mathsf{Sign}\) in subroutine \(\mathsf{VOLECommit}\) in subrouting \(\mathsf{BAVC}.\mathsf{Commit}\)
4. \(\mathsf{pmsg}_0 = \iota\), the empty string
5. \(\mathsf{pmsg}_1\) is the argument of \(\mathsf{H}_2^1\) in \(\mathsf{FAEST}.\mathsf{Sign}\) with \(\mu\), \(\mathsf{com}\) and \(\mathsf{iv}^{\mathsf{pre}}\) removed, i.e. \(\mathsf{pmsg}_1 = \mathbf{c}_1 \Vert \ldots \Vert \mathbf{c}_{\tau-1} \Vert \mathbf{c}_{\mathsf{mult}}\)
6. \(\mathsf{pmsg}_2\) is the argument of \(\mathsf{H}_2^2\) in \(\mathsf{FAEST}.\mathsf{Sign}\) with \(\mathsf{chall}_1\) removed
7. \(\mathsf{pmsg}_3\) is the argument of \(\mathsf{H}_2^3\) in \(\mathsf{FAEST}.\mathsf{Sign}\) with \(\mathsf{chall}_2\) removed
8. \(\mathsf{pmsg}_4\) is the signature, with \(\mathsf{chall}_3\) removed.

<span style="color:magenta">For \(\textcolor{magenta}{\mathsf{FAEST\text{-}EM}}\), \(\textcolor{magenta}{\mathsf{pmsg}_{-2}}\) is omitted. For clarity, we keep the numbering of rounds in this case, meaning that the prover messages are \(\textcolor{magenta}{\mathsf{pmsg}_{-3}, \mathsf{pmsg}_{-1}, \ldots}\) and similar for the challenges.</span> The challenges are

1. \(\mathsf{chall}_{-3} = \mathsf{iv}\)
2. \(\mathsf{chall}_{-2} = \mathsf{uhash}\)
3. \(\mathsf{chall}_{-1} = h_0 \Vert \ldots \Vert h_{\tau-1}\)
4. \(\mathsf{chall}_0 = \mathsf{com}\)
5. \(\mathsf{chall}_1\)
6. \(\mathsf{chall}_2\)
7. \(\mathsf{chall}_3\)

<span style="color:magenta">For \(\textcolor{magenta}{\mathsf{FAEST\text{-}EM}}\), \(\textcolor{magenta}{\mathsf{chall}_{-2}}\) is omitted.</span> The honest prover computes the prover messages as \(\mathsf{FAEST}.\mathsf{Sign}\) would compute the corresponding quantities, except: i) it samples \(r, \mathsf{iv}^{\mathsf{pre}}\) at random, ii) there is only one attempt to obtain a \(\mathsf{chall}_3\) with a suffix of \(w_{\mathsf{grind}}\) zeroes (denote the variant of \(\mathsf{FAEST}\) where Line 4 of \(\mathsf{FAEST}.\mathsf{Sign}\) is replaced by random sampling, and where only one, say random, value of \(\mathsf{ctr}\) is attempted, by \(\mathsf{FAEST}_r\) <span style="color:magenta">(\(\textcolor{magenta}{\mathsf{FAEST\text{-}EM}_r}\))</span>), and iii) it uses the challenges in place of hash values where \(\mathsf{FAEST}.\mathsf{Sign}\) calls \(\mathsf{H}_0, \mathsf{H}_1, \mathsf{H}_4\) or any of the \(\mathsf{H}_2^i\), \(i = 1, 2, 3\). Additionally, replace \(\mathsf{H}_5\) by an arbitrary fixed function. Note that as the change from \(\mathsf{FAEST}\) to \(\mathsf{FAEST}_r\) leaves verification unchanged and thus does not affect soundness.

The \(\mathsf{FAEST}\text{-}\mathrm{IP}^+\)verifier runs \(\mathsf{FAEST}.\mathsf{Verify}\), omitting Lines 4,5,13 and 18, and replacing Lines 21 and 22. The verifier parses \(\mathsf{pmsg}_{-1}\) as

\[
(\mathsf{com}_{i,j})_{i \in [0..\tau),\, j \in [0..N_i)} .
\]

When executing the reconstruction algorithm, it uses \(\mathsf{chall}_{-2}\) in place of \(\mathsf{H}_0(\mathsf{chall}_{-3})\). Whenever reconstruction recomputes a leaf commitment, the verifier rejects unless it equals the corresponding component of \(\mathsf{pmsg}_{-1}\).

The verifier does not call \(\mathsf{H}_1\) to derive the values \((h_i)_{i \in [0..\tau)}\) or \(\mathsf{com}\); it uses \(\mathsf{chall}_{-1}\) and \(\mathsf{chall}_0\), respectively, and verifies that they are consistent with the explicit leaf commitments as prescribed by the protocol.

Instead of Lines 21 and 22, the verifier compares the result \(\tilde{a}_0'\) of Line 20 with the value \(\tilde{a}_0\) from \(\mathsf{pmsg}_3\), and rejects if they differ, accepts otherwise. <span style="color:magenta">In case of \(\textcolor{magenta}{\mathsf{FAEST\text{-}EM}}\),</span>

<!-- PDF page 129 -->

<span style="color:magenta">the \(\textcolor{magenta}{\mathsf{FAEST}\text{-}\mathrm{IP}^+}\) verifier additionally rejects if any of the \(\textcolor{magenta}{\mathsf{com}_{i,j}}\) have more than one pre-image. This verifier is not efficient, which is not a problem as we are only interested in soundness of the IP.</span>

Note that \(\mathsf{FAEST}\text{-}\mathrm{IP}^+\) is in the plain model: We replaced the call to \(\mathsf{H}_3\) by random sampling, \(\mathsf{H}_5\) by an arbitrary function and all other hash calls by interaction.

We now describe the Fiat-Shamir transformation we apply to \(\mathsf{FAEST}\text{-}\mathrm{IP}^+\) to get back to a variant of FAEST (with random \(\mathsf{iv}^{\mathsf{pre}}, r\) and with an equivalent verification). For readability, we omit the output length parameter of the hash functions. The challenges are derived as follows.

1. \(\mathsf{chall}_{-3} = \mathsf{H}_4(\mathsf{pmsg}_{-3} \Vert H_2^0(\mathsf{pk} \Vert \mathsf{msg}))\)
2. \(\mathsf{chall}_{-2} = \mathsf{H}_0(\mathsf{chall}_{-3})\)
3. \(\mathsf{chall}_{-1} = h_0 \Vert \ldots \Vert h_\tau\) with \(h_i = \mathsf{H}_1(\mathsf{com}_{i,0} \Vert \mathsf{com}_{i,1} \Vert \ldots \mathsf{com}_{i,N_i})\)
4. \(\mathsf{chall}_0 := \mathsf{H}_1(\mathsf{chall}_{-1} \Vert \mathsf{pmsg}_0)\)
5. \(\mathsf{chall}_1 := \mathsf{H}_2^1(H_2^0(\mathsf{pk} \Vert \mathsf{msg}) \Vert \mathsf{chall}_0 \Vert \mathsf{pmsg}_1 \Vert \mathsf{iv}^{\mathsf{pre}})\)
6. \(\mathsf{chall}_2 := \mathsf{H}_2^2(\mathsf{chall}_1 \Vert \mathsf{pmsg}_2)\)
7. \(\mathsf{chall}_3 := \mathsf{H}_2^3(\mathsf{chall}_2 \Vert \mathsf{pmsg}_3)\)

There are three main ways in which this transformation deviates from all standard variants of Fiat-Shamir: i) \(\mathsf{chall}_{-1}\) is derived without hashing the previous challenge. ii) The function for deriving \(\mathsf{chall}_{-1}\) is not a random oracle. The two-step computation of \(\mathsf{com}\) is, however, only for efficiency (to allow parallel hashing), so it should be plausible that this is not a problem, and will be taken into account in the proof. iii) The instance (the public key) is pre-hashed and only included in the hash arguments for deriving \(\mathsf{chall}_{-3}\) and \(\mathsf{chall}_1\), the 5th challenge.

The standard Fiat-Shamir prover (outputting all \(\mathsf{pmsg}_i\)) and verifier (recomputing all \(\mathsf{chall}_i\)) with challenges derived as described above yield a variant \(\mathsf{FAEST}_r^{\mathrm{elc}}\) (“explicit leaf commitment”) of \(\mathsf{FAEST}_r\) <span style="color:magenta">(\(\textcolor{magenta}{\mathsf{FAEST}\text{-}\mathsf{EM}_r^{\mathrm{elc}}}\) of \(\textcolor{magenta}{\mathsf{FAEST}\text{-}\mathsf{EM}_r}\))</span> that is equivalent from a security point of view, and differs only in efficiency (see Lemma 10.50)

#### 10.11.7 RBR Soundness of \(\mathsf{FAEST}\text{-}\mathrm{IP}^+\).

We prove RBR soundness for the expanded IP.

**Lemma 10.48.** \(\mathsf{FAEST}\text{-}\mathrm{IP}^+\) has RBR soundness with passive prefix up to \(\mathsf{chall}_{-3}\), where challenge \(\mathsf{chall}_{-2}\) is isolated, with RBR soundness errors

\[
\begin{align}
\varepsilon_{-3} = \varepsilon_{-1} = \varepsilon_0 = {} & 0 \tag{17} \\
\varepsilon_{-2} = {} & \tau \cdot 2^{-\lambda} \tag{18} \\
\varepsilon_1 = \varepsilon_2 = \varepsilon_3 = \varepsilon := {} & d_{\mathsf{zk}} \cdot 2^{-\lambda} \tag{19}
\end{align}
\]

*Proof.* Define the state function \(\mathsf{RBRState}\) to output 1 if \(\mathsf{uhash}\) in \(\mathsf{chall}_{-2}\) defines a non-injective \(\mathcal{H}_{\mathsf{uhash}}\). If that is not the case, let \(g_1 = (\mathbf{u}_i, \mathbf{V}_i)_i\) be the VOLEs defined by the unique preimages of the \(\mathsf{com}_{i,j}\). If \(\mathsf{uhash}\) in \(\mathsf{chall}_{-2}\) defines an injective \(\mathcal{H}_{\mathsf{uhash},i}\) for each tweak \(i\), \(\mathsf{RBRState}\) is computed by extracting all commitments that are actually extractable as in Lemma 10.38 and applying the RBR state function from Lemma 10.40. Now the expression for \(\varepsilon_{-2}\) follows by the analysis in the proof of Lemma 10.19, and the expression for \(\varepsilon_1, \varepsilon_2, \varepsilon_3\) is due to Lemma 10.40. The passive prefix and isolation statements follow by construction of \(\mathsf{RBRState}\).

<span style="color:magenta">For \(\textcolor{magenta}{\mathsf{FAEST}\text{-}\mathsf{EM}}\), it suffices to additionally observe that we defined the verifier to reject whenever the extraction of the \(\textcolor{magenta}{\mathsf{com}_{i,j}}\) yields multiple pre-images.</span> \(\square\)

<!-- PDF page 130 -->

#### 10.11.8 \(\mathsf{FAEST}_r^{\mathrm{elc}}\) Soundness to \(\mathsf{FAEST}\text{-}\mathrm{IP}^+\) RBR Soundness.

We prove the soundness of FAEST based on the round-by-round soundness of \(\mathsf{FAEST}\text{-}\mathrm{IP}^+\), using Lemma 10.44 and the notation introduced in Section 10.11.2. For signature schemes, we consider a notion of soundness where an adversary presented with an invalid public key cannot produce a valid message-signature pair, except with the soundness advantage \(\mathsf{AdvSnd}\).

**Lemma 10.49.** For any static QROM adversary \(\mathcal{A}^{\mathsf{H}_0, \mathsf{H}_1, \mathsf{H}_2^0, \mathsf{H}_2^1, \mathsf{H}_2^2, \mathsf{H}_2^3, \mathsf{H}_4}\) against \(\mathsf{FAEST}_r^{\mathrm{elc}} = \mathsf{FS}[\mathsf{FAEST}\text{-}\mathrm{IP}^+]\) that makes a total of \(Q_0, Q_1, Q_{2,0}, Q_{2,1}, Q_{2,2}, Q_{2,3}, Q_4\) quantum queries to its oracles \(\mathsf{H}_0, \mathsf{H}_1, \mathsf{H}_2^0, \mathsf{H}_2^1, \mathsf{H}_2^2, \mathsf{H}_2^3, \mathsf{H}_4\), respectively,

\[
\mathsf{AdvSnd}_{\mathcal{A}}^{\mathsf{FAEST}_r^{\mathrm{elc}}} \le 10(\tau + 1) \cdot Q^3 \cdot 2^{-2\lambda} + 10 \cdot Q^2 \cdot (\tau + d_{\mathsf{zk}}) \cdot 2^{-\lambda}.
\]

<span style="color:magenta">For \(\textcolor{magenta}{\mathsf{FAEST}\text{-}\mathsf{EM}}\), the advantage is instead bounded as</span>

\[
\textcolor{magenta}{\mathsf{AdvSnd}_{\mathcal{A}}^{\mathsf{FAEST}\text{-}\mathsf{EM}_r^{\mathrm{elc}}} \le 10(\tau + 1) \cdot Q^3 \cdot 2^{-2\lambda} + 10 \cdot Q^2 \cdot d_{\mathsf{zk}} \cdot 2^{-\lambda}.}
\]

Here,

\[
Q = Q_0 + Q_1 + Q_{2,0} + Q_{2,1} + Q_{2,2} + Q_{2,3} + Q_4 + 2\tau + d_{\mathsf{zk}} + 12.
\]

*Proof.* We instantiate the random oracles via domain separation of a random oracle \(\mathsf{H}\) with sufficiently large output length for this proof, by setting \(\mathsf{H}_i^j = \mathsf{H}(i \Vert j \Vert \cdot)\) truncated to the correct output length, with appropriate encoding of the number prefixes, where \(\mathsf{H}_i^0 := \mathsf{H}_i\) for \(i \in \{0, 1, 3, 4\}\). For ease of notation, we define \(\hat{\mathsf{H}}_i\) such that \(\hat{\mathsf{H}}_i\) is used to derive \(\mathsf{chall}_i\). In particular, \(\hat{\mathsf{H}}_{-1}\) is the function used to map \(\mathsf{com}_{0,0} \Vert \mathsf{com}_{0,1} \Vert \ldots \mathsf{com}_{0,N_0} \Vert \mathsf{com}_{1,0} \Vert \ldots \mathsf{com}_{\tau-1,N_{\tau-1}}\) to \(h_0 \Vert \ldots \Vert h_{\tau-1}\). Let \(T^{\mathit{\Pi}}\) be the set of transcripts for \(\mathit{\Pi}\) and \(\mathcal{R}_i^j\) the range of \(\mathsf{H}_i^j\), \(\hat{\mathcal{R}}_i\) the range of \(\hat{\mathsf{H}}_i\), \(M_i^j = \left\lvert \mathcal{R}_i^j \right\rvert\) and \(\hat{M}_i = \lvert \mathcal{R}_i \rvert\). To use Lemma 10.44, we define the following predicate on pairs of partial transcripts \(\mathsf{trc} = (\mathsf{msg}, \mu, \mathsf{pmsg}_{-3}, \mathsf{chall}_{-3}, \ldots, \mathsf{chall}_i)\),

\[
\begin{aligned}
\mathrm{pred}_{\mathsf{pk},\mathsf{H}}(\mathsf{trc}, \mathsf{msg}) = {} & \mathsf{RBRState}(\mathsf{pk}, \mathsf{trc}) \\
& \wedge \neg \mathsf{RBRState}(\mathsf{pk}, \mathsf{trc}_{i-1}) \\
& \wedge \Big( \forall j \in [-3 : i] \setminus \{-1, 1\} : \mathsf{chall}_j = \hat{\mathsf{H}}_j(\mathsf{chall}_{j-1} \Vert \mathsf{pmsg}_j) \Big) \\
& \wedge \Big( i < -1 \vee \mathsf{chall}_{-1} = \hat{\mathsf{H}}_{-1}(\mathsf{pmsg}_{-1}) \Big) \\
& \wedge \Big( i < 1 \vee \mathsf{chall}_1 = \hat{\mathsf{H}}_1(\mu \Vert \mathsf{chall}_0 \Vert \mathsf{pmsg}_1 \Vert \mathsf{pmsg}_{-3}) \Big) \\
& \wedge \mathsf{H}_2^0(\mathsf{pk}, \mathsf{msg}) = \mu
\end{aligned}
\]

Here we have defined the truncation \(\mathsf{trc}_{i-1} = (\mathsf{msg}, \mu, \mathsf{pmsg}_1, \mathsf{chall}_1, \ldots, \mathsf{chall}_{i-1})\). If \(\mathrm{pred}_{\mathsf{pk},\mathsf{H}}(\mathsf{trc}, \mathsf{msg})\), we say \((\mathsf{trc}, \mu)\) is *bad* for \(\mathsf{H}\). We further define a predicate \(\mathsf{P} : (\mathcal{Y} \cup \{\bot\})^{\mathcal{X}} \to \{0, 1\}\) by \(\mathsf{P}(D) :\Leftrightarrow\) there exists bad \((\mathsf{trc}, \mu)\) for \(D\). \(\mathsf{P}\) has \((\tau + 4)\)-local witnesses. I particular if \((\mathsf{trc}, \mu)\) is bad for \(D\) and \(\mathsf{trc}\) ends in \(\mathsf{chall}_{-3}\) or \(\mathsf{chall}_{-2}\), then a 1-local witness exists as \(\mathsf{chall}_{-2}\) is isolated and \(\mathsf{chall}_{-3}\) has RBR soundness error 0 so \(\mathsf{trc}\) cannot actually end in \(\mathsf{chall}_{-2}\) and fulfil pred. If \(\mathsf{trc}\) ends in \(\mathsf{chall}_i\) for \(i \in [-1 : 3]\), the list of random oracle inputs in the domains of \(\mathsf{H}_1\), \(\mathsf{H}_2^0\) and \(\hat{\mathsf{H}}_i\), \(i = 1, 2, 3\), queried when evaluating \(\mathrm{pred}_{\mathsf{pk},\mathsf{H}}(\mathsf{trc}, \mathsf{msg})\) is a witness if \(\mathrm{pred}_{\mathsf{pk},\mathsf{H}}(\mathsf{trc}, \mu)\). The at most \(\tau + 5\) inputs include the \(\tau\) inputs to \(\mathsf{H}_1\) for deriving \(\mathsf{chall}_{-1}\). We call \(i\) the length of the witness. In the following we denote by \(D_i^j\) and \(\hat{D}_i\) the partial functions obtained in the same way as \(\mathsf{H}_i^j\) and \(\hat{\mathsf{H}}_i\) are obtained from \(\mathsf{H}\). We also define the collision predicate \(\mathsf{P}_C\) by setting \(\mathsf{P}_C(D)\) iff there exist inputs \(x \neq x'\) in the domain of the same hash function \(H_1\) or \(H_2^i\), \(i = 0, 1, 2, 3\) such that \(D(x) = D(x') \neq \bot\) (to be understood with respect to the appropriate truncated output). Note that this prevents collisions for \(\mathsf{chall}_{-1}\) as well as \(\hat{\mathsf{H}}_0 = \mathsf{H}_1\) is used for deriving \(\mathsf{chall}_{-1}\). The collision predicate clearly has \((\tau + 5)\)-local witnesses (it has 2-local witnesses). We construct algorithm \(\mathcal{B}^{\mathsf{H}}\) as follows.

<!-- PDF page 131 -->

\(\mathcal{B}^{\mathsf{H}}\) runs \((\mathsf{msg}, \pi) \leftarrow \mathcal{A}^{\mathsf{H}}\) and recomputes the challenges. Denote the completed transcript by \(\mathsf{trc}\). If there exists \(i\) such that \(\mathsf{RBRState}(\mathsf{pk}, \mathsf{trc}_i)\) and \(\neg \mathsf{RBRState}(\mathsf{pk}, \mathsf{trc}_{i-1})\), output the predicate witness \(z\), else, output \(\bot\). By RBR soundness (Lemma 10.48) we have

\[
\begin{align}
\Pr_{\pi \leftarrow \mathcal{A}^{\mathsf{H}}(\mathsf{pk})}[\text{verifier accepts } \pi] &\le \Pr_{z \leftarrow \mathcal{B}^{\mathsf{H}}}[\langle z, \mathsf{P}, \mathsf{H} \rangle] \notag \\
&\le \Pr_{z \leftarrow \mathcal{B}^{\mathsf{H}}}[\langle z, \mathsf{P} \vee \mathsf{P}_C, \mathsf{H} \rangle] \tag{20}
\end{align}
\]

We now aim to bound the quantity

\[
\max_{\substack{x,D: \\ \lvert D \rvert \le k \\ \neg \mathsf{P}'(D)}} \Pr_{u \leftarrow \mathcal{Y}}[\mathsf{P}'(D[x \mapsto u])]
\]

for \(\mathsf{P}' = \mathsf{P} \vee \mathsf{P}_C\). Here, \(D\) is a partial function with the same domain and range as \(\mathsf{H}\). We denote by \(\lvert D_i \rvert\) the number of different inputs \(x\) in the domain of \(\hat{\mathsf{H}}_i\) such that \(D(x) \neq \bot\). We distinguish different cases depending on which domain \(x\) is from.

1. \(x\) is in the domain of \(\hat{\mathsf{H}}_{-3}\). As the RBR soundness error for this round is 0 and RBR soundness holds with passive prefix up to \(\mathsf{chall}_{-2}\), we have

    \[
    \Pr_{u \leftarrow \mathcal{Y}}[\mathsf{P}'(D[x \mapsto u])] \le 0
    \]

2. \(x\) is in the domain of \(\hat{\mathsf{H}}_{-2}\). There are two ways to fulfill \(\mathsf{P}'(D[x \mapsto u])\), i) if a collision occurs, i.e., \(\exists x' : \hat{D}_{-2}(x) = \hat{D}_{-2}(x') \neq \bot\), or ii) if a \(u\) is chosen such that \(\mathsf{RBRState}(\mathsf{pk}, \tau \vert x \vert u) = 1\). By Lemma 10.48, \(\mathsf{chall}_{-2}\) is isolated, thus we have

    \[
    \Pr_{u \leftarrow \mathcal{Y}}[\mathsf{P}'(D[x \mapsto u])] \le \frac{\lvert \hat{D}_{-2} \rvert}{\hat{M}_{-2}} + \tau \cdot 2^{-\lambda} =: \hat{\delta}_{-2}
    \]

    using the RBR soundness error given by Lemma 10.48.

3. \(x\) is in the domain of \(\mathsf{H}_1\). For \(D\) with \(\neg \mathsf{P}'(D)\), there are 2 ways to fulfil \(\mathsf{P}'(D[x \mapsto u])\). The first one is if a new collision is found, i.e. \(\exists x' : D_1^0(x) = D_1^0(x') \neq \bot\). This happens with probability at most \(\frac{k}{M_1^0}\). The second one is that there exists \(x' = h_0 \Vert \ldots \Vert h_{\tau-1}\) in the domain of \(\mathsf{H}_1\) such that \(D_1^0(x') \neq \bot\) and there exists \(i \in [0, \tau)\) such that \(u = h_i\), or \(x' = \mu \Vert \mathsf{com} \Vert \mathsf{pmsg}_1 \mathsf{pmsg}_{-3} \Vert\) in the domain of \(\hat{\mathsf{H}}_1\) such that \(u = \mathsf{com}\). This happens with probability at most \(\frac{\tau k}{M_1} + \frac{k}{M_2^1}\). In summary, we get

    \[
    \Pr_{u \leftarrow \mathcal{Y}}[\mathsf{P}'(D[x \mapsto u])] \le \frac{(\tau + 1)\lvert D_1 \rvert}{M_1} + \frac{\hat{D}_1}{\hat{M}_1} =: \delta_1.
    \]

4. \(x\) is in the domain of \(H_2^0\). The only way to fulfil \(\mathsf{P}'(D[x \mapsto u])\) in this case is by forming a collision, so

    \[
    \Pr_{u \leftarrow \mathcal{Y}}[\mathsf{P}'(D[x \mapsto u])] \le \frac{\lvert D_2^0 \rvert}{\hat{M}_i} =: \delta_{2,0}
    \]

5. \(x\) is in the domain of \(\hat{\mathsf{H}}_i\) for \(i = 1, 2\). For \(D\) with \(\neg \mathsf{P}'(D)\), there are 3 ways to fulfil \(\mathsf{P}'(D[x \mapsto u])\). The first option is that there exists \(x'\) in the domain of \(\hat{\mathsf{H}}_i\), \(x' \neq x\) such that \(D(x') = u\) (i.e. a new collision has formed). The second option is that a new witness of length \(i' > i\) for \(\mathsf{P}\) is completed. In this case, there exists \(\mathsf{pmsg}_{i+1}\) such that \(\hat{D}_{i+1}(u \Vert \mathsf{pmsg}_{i+1}) \neq \bot\). The third option is that a new witness of length \(i\) for \(\mathsf{P}\)

<!-- PDF page 132 -->

is completed. In this case, it is necessary that there exists a partial witness (which is unique by \(\neg \mathsf{P}_C(D)\))

\[
\begin{aligned}
z = {} & \Big( 0 \Vert 0 \Vert \mathsf{iv}, 1 \Vert 1 \Vert \mathsf{com}_{0,0} \Vert \ldots \Vert \mathsf{com}_{0,N_0}, \ldots, 1 \Vert 1 \Vert \mathsf{com}_{\tau-1,0} \Vert \ldots \Vert \mathsf{com}_{\tau-1,N_{\tau-1}}, \\
& \qquad 1 \Vert 1 \Vert \mathsf{chall}_{-1}, 2 \Vert 1 \Vert \mu \Vert \mathsf{chall}_0 \Vert \mathsf{pmsg}_1 \Vert \mathsf{pmsg}_{-3} \Big)
\end{aligned}
\]

if \(i = 2\), and a partial witness of the same form except without the last entry if \(i = 1\), with the following properties. Let \(\mathsf{chall}_{i-1} = \hat{D}_{i-1}(z_{\mathrm{last}})\), where \(z_{\mathrm{last}}\) is the last entry of \(z\), let \(\mathsf{trc}\) be the transcript obtained from \(z\), and let \(\mathsf{trc}_{i-2}\) be its truncation to the second-to-last challenge. Then

- (a) \(z\) is consistent, i.e., recomputing the \(\mathsf{chall}_i\) that appear in the entries of \(z\) using \(D\) succeeds
- (b) \(\mathsf{RBRState}(\mathsf{pk}, \mathsf{trc}_{i-2}) = 0\)
- (c) there exists \(\mathsf{pmsg}_i\) such that \(x = 2 \Vert i \Vert \mathsf{chall}_{i-1} \Vert \mathsf{pmsg}_i\) and \(\mathsf{RBRState}(\mathsf{pk}, (\mathsf{pmsg}_1, \mathsf{chall}_1, \ldots, \mathsf{pmsg}_i, u)) = 1\).

In summary, we have

\[
\Pr_{u \leftarrow \mathcal{Y}}[\mathsf{P}'(D[x \mapsto u])] \le \frac{\lvert \hat{D}_i \rvert + \lvert \hat{D}_{i+1} \rvert}{\hat{M}_i} + \varepsilon =: \hat{\delta}_i,
\]

where the term \(\frac{\lvert \hat{D}_i \rvert + \lvert \hat{D}_{i+1} \rvert}{\hat{M}_i}\) is from the first and second option, we have used RBR soundness from Lemma 10.48 to bound the probability

\[
\Pr_{u \leftarrow \mathcal{Y}}[\mathsf{RBRState}(\mathsf{pk}, (\mathsf{pmsg}_1, \mathsf{chall}_1, \ldots, \mathsf{pmsg}_i, u))] \le \varepsilon
\]

in the third option, and \(\varepsilon\) is defined in Lemma 10.48.

6. \(x\) is in the domain of \(\hat{\mathsf{H}}_3\). The analysis here is identical to item 4., except that \(\hat{\mathsf{H}}_3\) is not included in the collision predicate, and \(\mathsf{chall}_3\) is the last challenge, so only option 3 exists for \(\hat{\mathsf{H}}_3\). We thus get

    \[
    \Pr_{u \leftarrow \mathcal{Y}}[\mathsf{P}'(D[x \mapsto u])] \le \varepsilon =: \hat{\delta}_3
    \]

    in this case

In conclusion, we have

\[
\max_{\substack{x,D: \\ \lvert D \rvert \le k \\ \neg \mathsf{P}'(D)}} \Pr_{u \leftarrow \mathcal{Y}}[\mathsf{P}'(D[x \mapsto u])] \le \max(\hat{\delta}_{-2}, \delta_1, \delta_{2,0}, \hat{\delta}_1, \hat{\delta}_2, \hat{\delta}_3) := \delta(k).
\]

Using Equation (20), and applying Lemma 10.44 to the \((\tilde{Q} + \tau + 7)\)-query algorithm \(\mathcal{B}\), where \(\tilde{Q} = Q_0 + Q_1 + Q_{2,0} + Q_{2,1} + Q_{2,2} + Q_{2,3} + Q_4\), we obtain

\[
\begin{aligned}
& \Pr_{(\mathsf{pk},\pi) \leftarrow \mathcal{A}^{\mathsf{H}_1, \mathsf{H}_2^1, \ldots, \mathsf{H}_2^\ell}}[\mathsf{pk} \notin \mathcal{L} \wedge \text{verifier accepts}] \\
& \le \left( \sum_{k=1}^{\tilde{Q}+2\tau+12} \sqrt{10 \max_{\substack{x,D: \\ \lvert D \rvert \le k \\ \neg \mathsf{P}(D)}} \Pr_{u \leftarrow \mathcal{Y}}[\mathsf{P}(D[x \mapsto u])]} \right)^{2} \\
& \le \left( \sum_{k=1}^{\tilde{Q}+2\tau+12} \sqrt{10 \delta(k)} \right)^{2} \\
& \le 10(\tilde{Q} + 2\tau + 12) \sum_{k=1}^{\tilde{Q}+2 \cdot \tau+12} \delta(k)
\end{aligned}
\]

<!-- PDF page 133 -->

Here, the third inequality is the Cauchy-Schwarz inequality. Evaluating the maximum for the FAEST parameters and upper-bounding by a sum when it depends on \(Q\) which term is larger we get \(\delta(k) \le (\tau + 1)(\tilde{Q} + 2\tau + 12)2^{-2\lambda} + (\tau + d_{\mathsf{zk}}) \cdot 2^{-\lambda}\) and thus

\[
\begin{aligned}
& \Pr_{(\mathsf{pk},\pi) \leftarrow \mathcal{A}^{\mathsf{H}_1, \mathsf{H}_2^1, \ldots, \mathsf{H}_2^\ell}}[\mathsf{pk} \notin \mathcal{L} \wedge \text{verifier accepts}] \\
& \le 10(\tau + 1)(\tilde{Q} + 2\tau + 12)^3 2^{-2\lambda} + 10(\tilde{Q} + 2\tau + 12)^2 (\tau + d_{\mathsf{zk}}) \cdot 2^{-\lambda}.
\end{aligned}
\]

<span style="color:magenta">For \(\textcolor{magenta}{\mathsf{FAEST}\text{-}\mathsf{EM}}\), \(\textcolor{magenta}{\mathsf{chall}_{-2}}\) does not exist and the RBRState function can only flip after \(\textcolor{magenta}{\mathsf{chall}_1}\) at the earliest. The term \(\textcolor{magenta}{10(\tilde{Q} + 2\tau + 12)^2 (\tau + d_{\mathsf{zk}}) \cdot 2^{-\lambda}}\) thus becomes \(\textcolor{magenta}{Q^2}\), \(\textcolor{magenta}{10(\tilde{Q} + 2\tau + 12)^2 \cdot d_{\mathsf{zk}} \cdot 2^{-\lambda}}\).</span> \(\square\)

#### 10.11.9 \(\mathsf{FAEST}\) \(\mathsf{EUF}\text{-}\mathsf{KO}\) \(\Leftarrow\) \(\mathsf{FAEST}_r^{\mathrm{elc}}\)Soundness

**Lemma 10.50.** Let \(\mathcal{A}^{\mathsf{H}_0, \mathsf{H}_1, \mathsf{H}_2^0, \mathsf{H}_2^1, \mathsf{H}_2^2, \mathsf{H}_2^3, \mathsf{H}_3, \mathsf{H}_4, \mathsf{H}_5}\) be a QROM \(\mathsf{EUF}\text{-}\mathsf{KO}\) adversary against FAEST that makes a total of \(Q_0, Q_1, Q_{2,0}, Q_{2,1}, Q_{2,2}, Q_{2,3}, Q_3, Q_4, Q_5\) queries to its oracles. Then there exist a quantum PRG adversary \(\mathcal{B}_1\) against \(\mathsf{OWF}\) and a QROM adversary \(\mathcal{B}^{\mathsf{H}_0, \mathsf{H}_1, \mathsf{H}_2^0, \mathsf{H}_2^1, \mathsf{H}_2^2, \mathsf{H}_2^3, \mathsf{H}_4, \mathsf{H}_5}\) against \(\mathsf{FAEST}_r^{\mathrm{elc}}\) that makes at most a total of \(Q_0 + 1, Q_1 + \tau + 1, Q_{2,0} + 1, Q_{2,1} + 1, Q_{2,2} + 1, Q_{2,3} + 1, Q_4 + 1, Q_5 + n_{\mathsf{mult}}\) queries to its oracles such that

\[
\mathsf{AdvEUFKO}_{\mathcal{A}}^{\mathsf{FAEST}} \le \frac{1}{1 - \frac{\mathsf{dom}(\mathsf{OWF})}{\mathsf{cod}(\mathsf{OWF})}} \cdot \big( \mathsf{AdvSnd}_{\mathcal{B}}^{\mathsf{FAEST}_r^{\mathrm{elc}}} + \mathsf{AdvPRG}_{\mathcal{B}_1}^{\mathsf{OWF}} \big)
\]

<span style="color:magenta">For \(\textcolor{magenta}{\mathsf{FAEST}\text{-}\mathsf{EM}}\), there exists an adversary \(\textcolor{magenta}{\mathcal{C}}\) against the almost injectivity (Definition 10.13) of \(\mathsf{PRG}\) such that the following similar bound holds.</span>

\[
\textcolor{magenta}{\mathsf{AdvEUFKO}_{\mathcal{A}}^{\mathsf{FAEST}\text{-}\mathsf{EM}} \le \frac{1}{1 - \frac{\mathsf{dom}(\mathsf{OWF})}{\mathsf{cod}(\mathsf{OWF})}} \cdot \big( \mathsf{AdvSnd}_{\mathcal{B}}^{\mathsf{FAEST}\text{-}\mathsf{EM}_r^{\mathrm{elc}}} + \mathsf{AdvPRG}_{\mathcal{B}_1}^{\mathsf{OWF}} + \mathsf{AdvOivInj}_{\mathcal{C}}^{\mathsf{PRG}_{2\lambda}}[L] \big).}
\]

*Proof.* First, define \(\mathcal{A}'^{\mathsf{H}_0, \mathsf{H}_1, \mathsf{H}_2^0, \mathsf{H}_2^1, \mathsf{H}_2^2, \mathsf{H}_2^3, \mathsf{H}_4, \mathsf{H}_5}\) as identical to \(\mathcal{A}\) except that it simulates \(\mathsf{H}_3\) locally. As \(\mathsf{FAEST}.\mathsf{Verify}\) does not call \(\mathsf{H}_3\), this change is perfectly indistinguishable, so

\[
\mathsf{AdvSnd}_{\mathcal{A}}^{\mathsf{FAEST}} = \mathsf{AdvSnd}_{\mathcal{A}}^{\mathsf{FAEST}_r} = \mathsf{AdvSnd}_{\mathcal{A}'}^{\mathsf{FAEST}_r}.
\]

Now define a prover \(\mathcal{B}\) for \(\mathsf{FAEST}_r^{\mathrm{elc}}\) as follows. \(\mathcal{B}(\mathsf{pk})\) runs \((\mathsf{msg}, \sigma) \leftarrow \mathcal{A}(\mathsf{pk})\) and then \(\mathsf{FAEST}.\mathsf{Verify}(\mathsf{msg}, \mathsf{pk}, \sigma)\), storing intermediate results of the verification computation as needed for the following. For each prover message of the 7-challenge IP, we will now describe how the data contained in it (and thus in a \(\mathsf{FAEST}_r^{\mathrm{elc}}\) proof) that are not part of a \(\mathsf{FAEST}_r\) signature are generated. For \(\mathsf{pmsg}_{-1}\), use the values \(h_{i,j}\) hashed in Line 36 of \(\mathsf{BAVC}.\mathsf{Reconstruct}\) (as called by \(\mathsf{VOLEReconstruct}\), as called by \(\mathsf{FAEST}.\mathsf{Verify}\)) in place of \(\mathsf{com}_{i,j}\). For \(\mathsf{pmsg}_i\), \(i = 1, 2, 3\), use the hash input of lines 13, 18, and 21 of \(\mathsf{FAEST}.\mathsf{Verify}\), respectively. By contsruction, if \(\mathsf{FAEST}.\mathsf{Verify}\) accepts, then the resulting proof is accepted by \(\mathsf{FAEST}_r^{\mathrm{elc}}\) verification. We have thus shown that

\[
\mathsf{AdvSnd}_{\mathcal{A}}^{\mathsf{FAEST}} = \mathsf{AdvSnd}_{\mathcal{B}}^{\mathsf{FAEST}_r^{\mathrm{elc}}}.
\]

<span style="color:magenta">For \(\textcolor{magenta}{\mathsf{FAEST}\text{-}\mathsf{EM}}\), the same argument shows that</span>

\[
\textcolor{magenta}{\mathsf{AdvSnd}_{\mathcal{A}}^{\mathsf{FAEST}\text{-}\mathsf{EM}} = \mathsf{AdvSnd}_{\mathcal{B}}^{\widetilde{\mathsf{FAEST}\text{-}\mathsf{EM}_r^{\mathrm{elc}}}},}
\]

<span style="color:magenta">where \(\textcolor{magenta}{\widetilde{\mathsf{FAEST}\text{-}\mathsf{EM}_r^{\mathrm{elc}}}}\) is identical to \(\textcolor{magenta}{\mathsf{FAEST}\text{-}\mathsf{EM}_r^{\mathrm{elc}}}\) except that the verifier does not reject when one of the \(\textcolor{magenta}{\mathsf{com}_{i,j}}\) has multiple pre-images. We now construct adversary \(\textcolor{magenta}{\mathcal{C}}\) against</span>

<!-- PDF page 134 -->

<span style="color:magenta">the almost injectivity game from Definition 10.13 as follows. \(\textcolor{magenta}{\mathcal{C}}\) runs \(\textcolor{magenta}{\mathcal{A}}\) while simulating oracles locally. It then outputs the list of \(\textcolor{magenta}{\mathsf{com}_{i.j}}\) computed from the signature submitted by \(\textcolor{magenta}{\mathcal{A}}\), together with the challenge \(\textcolor{magenta}{\mathsf{iv}}\) output by \(\textcolor{magenta}{\mathsf{H}_4}\) when queried on \(\textcolor{magenta}{\mathsf{iv}^{\mathsf{pre}}}\). We thus have</span>

\[
\textcolor{magenta}{\mathsf{AdvSnd}_{\mathcal{B}}^{\widetilde{\mathsf{FAEST}\text{-}\mathsf{EM}_r^{\mathrm{elc}}}} - \mathsf{AdvSnd}_{\mathcal{B}}^{\mathsf{FAEST}\text{-}\mathsf{EM}_r^{\mathrm{elc}}} \le \mathsf{AdvOivInj}_{\mathcal{C}}^{\mathsf{PRG}_{2\lambda}}[L].}
\]

The claim then follows by applying Equation (12) proven in the proof of Theorem 10.30, which holds for any computational model. \(\square\)

#### 10.11.10 Multi-hiding

**Lemma 10.51 (\(\mathsf{VOLECommit}\) is multi-hiding).** Consider the multi-hiding experiment from Lemma 10.24 but with an adversary that has quantum access to its oracles.

Then, with the same definitions of adversaries as in Lemma 10.24,

\[
\begin{aligned}
\Pr[\mathsf{G}_0^* = 1] \le {} & e^{Q \cdot (\beta_{\mathsf{root}}^2 + 4\tau \lceil \log(L) - 1 \rceil \beta^2 + \tau a_{\mathsf{leaf}}^2)/2^{128}} \cdot \Big( \Pr[\mathsf{G}_1^* = 1] \\
& + Q \cdot \mathsf{AdvPRP}_{\mathcal{B}_{1.1}}^{\mathsf{PRG}_{\mathsf{root}}}[1] + Q \cdot \tau \lceil \log(L) - 1 \rceil \cdot \mathsf{AdvPRP}_{\mathcal{B}_1}^{\mathsf{PRG}_{2\lambda}}[1] \\
& + Q \cdot \tau \cdot \mathsf{AdvPRP}_{\mathcal{B}_{2,3}}^{\mathsf{leaf}} \\
& + 2^{-\lambda} + \frac{3}{2} Q 2^{-\lambda} + Q \cdot \sqrt{K_{\max} \cdot n_{\mathsf{mult}} \cdot Q_5 \cdot 2^{-(128+\lambda)}} + 2 n_{\mathsf{mult}} Q^2 K_{\max} 2^{-(128+\lambda)}. \Big)
\end{aligned}
\]

with all quantities defined as in Lemma 10.51.

*Proof.* The proof is identical to the case without quantum oracle access, except for the hybrid transition where \(\mathsf{H}_5\) is programmed. Here, the distinguishability of the programmed and un-programmed games is

\[
2^{-\lambda} + \frac{3}{2} \sqrt{n_{\mathsf{mult}} \cdot K_{\max} Q_5 \cdot 2^{-(128+\lambda)}} + 2 n_{\mathsf{mult}} (j - 1) K_{\max} \cdot 2^{-(128+\lambda)}
\]

instead, by an application of the adaptive reprogramming lemma [GHHM21]. Summing over \(j\) yields the desired bound.

\(\square\)

#### 10.11.11 Quantum-Guess Unpredictability of \(\mathsf{VOLECommit}\).

We start by proving a quantum generalization of Lemma 10.25.

**Lemma 10.52 (\(\mathsf{VOLECommit}\) is quantum-list unpredictable).** Fix admissible \(\mathtt{param}\), \(\mathtt{param}_{\mathsf{VOLE}}\). Let \(\beta = \frac{\lambda}{128}\). Define algorithm \(\mathcal{B}\) as follows: On input \(\mu\), run Lines 2–5 of \(\mathsf{ExpUnpred}\) defined in Lemma 10.25 and output \(C = (C_{\mathsf{pub}}, C_{\mathsf{aux}})\), where \(C_{\mathsf{pub}}\) is defined as in Lemma 10.25 and \(C_{\mathsf{aux}}\) consists of the remaining output values.

For any adversary \(\mathcal{A}\) which makes at most \(Q_1\) queries to \(\mathsf{H}_1\) and outputs lists \(\mathcal{L}\) of size at most \(Q_{\mathsf{com}}\), define

\[
\begin{aligned}
\gamma &= e^{(4 \lceil \log(L) \rceil \beta^2 + 16 \beta^2)/2^{128}}, \\
\varepsilon &= 3 \sqrt{\lceil \log(L) \rceil \cdot \mathsf{AdvPRP}_{\mathcal{B}}^{\mathsf{PRG}_{2\lambda}}[1] + \mathsf{AdvPRP}^{\mathsf{LeafCommit}}[1] + 3 \sqrt{Q_1} \cdot 2^{-\lambda} + Q_{\mathsf{com}} \cdot 2^{-2\lambda}}.
\end{aligned}
\]

Then \(\mathcal{B}\) is \((\gamma, \varepsilon)\)-quantum-list unpredictable. Here we write \(\mathsf{AdvPRP}^{\mathsf{LeafCommit}}\) for \(\mathsf{AdvPRP}^{\mathsf{PRG}_{4\lambda}}\) in \(\mathsf{FAEST}\), and \(\mathsf{AdvPRP}^{\mathsf{PRG}_{2\lambda}}\) in \(\mathsf{FAEST}\text{-}\mathsf{EM}\).

<!-- PDF page 135 -->

*Proof.* Denote

\[
\mathsf{G}_b^{\mathsf{unpred}} = \mathsf{ExpQUnpred}_{b,\mathcal{A}}^{\mathcal{B}}.
\]

We first add the membership measurement to \(\mathsf{G}_0^{\mathsf{unpred}}\), before making any changes to the distribution of \(\mathsf{VOLECommit}\).

Define \(\widetilde{\mathsf{G}}_0^{\mathsf{unpred}}\) to be identical to \(\mathsf{G}_0^{\mathsf{unpred}}\), except that after \(C\) has been generated, the binary membership measurement from Line 3(a) of the quantum-list unpredictability experiment is applied to \(L\). Its outcome is ignored, and the second invocation of \(\mathcal{A}\) is performed regardless of the outcome.

Let \(p\) denote the probability that this measurement returns 1. By the gentle measurement lemma,

\[
\left\lvert \Pr[\mathsf{G}_0^{\mathsf{unpred}} = 1] - \Pr[\widetilde{\mathsf{G}}_0^{\mathsf{unpred}} = 1] \right\rvert \le 2\sqrt{p}.
\]

Moreover, \(\widetilde{\mathsf{G}}_0^{\mathsf{unpred}}\) and \(\mathsf{G}_1^{\mathsf{unpred}}\) perform exactly the same measurement on exactly the same state. Conditioned on the measurement returning 0, the two games proceed identically, while conditioned on outcome 1, \(\mathsf{G}_1^{\mathsf{unpred}}\) outputs 0. Hence

\[
\Pr[\widetilde{\mathsf{G}}_0^{\mathsf{unpred}} = 1] \le \Pr[\mathsf{G}_1^{\mathsf{unpred}} = 1] + p.
\]

Consequently,

\[
\Pr[\mathsf{G}_0^{\mathsf{unpred}} = 1] \le \Pr[\mathsf{G}_1^{\mathsf{unpred}} = 1] + 2\sqrt{p} + p \le \Pr[\mathsf{G}_1^{\mathsf{unpred}} = 1] + 3\sqrt{p}. \tag{21}
\]

It remains to bound \(p\). We do so using an event-only game, so the second stage of \(\mathcal{A}\) will play no role in the remainder of the proof.

For each entry in \(L\), consider only its \(\mathsf{com}\)-component, and let the corresponding binary measurement test whether at least one of these components equals the generated \(\mathsf{com}\). Since membership of the complete \(C_{\mathsf{pub}}\) in the list implies equality of its \(\mathsf{com}\)-component, the projector for the original membership measurement is upper-bounded in the Loewner order by the projector for this coarser measurement. Let \(\mathsf{G}_0^{\mathsf{hit}}\) be the event-only game which runs the first stage of \(\mathcal{A}\), generates \(\mathsf{com}\) according to the real commitment algorithm, applies this coarser measurement, and outputs its outcome. Then

\[
p \le \Pr[\mathsf{G}_0^{\mathsf{hit}} = 1].
\]

Importantly, \(\mathsf{G}_0^{\mathsf{hit}}\) depends on the output of the challenger only through \(\mathsf{com}\). We may therefore discard all the other values generated by \(\mathsf{VOLECommit}\), and in particular need only consider the computation of the BAVC commitment.

We now apply the same GGM-path and \(\mathsf{LeafCommit}\) game hops as in the proof of Lemma 10.25, randomizing only a single leaf, say \((i, j) = (0, 0)\). Let \(\mathsf{G}_2^{\mathsf{hit}}\) denote the resulting event-only game. The same PRG and divergence argument gives

\[
\begin{align}
\Pr[\mathsf{G}_0^{\mathsf{hit}} = 1] \le \gamma \Big( & \Pr[\mathsf{G}_2^{\mathsf{hit}} = 1] + \lceil \log(L) \rceil \cdot \mathsf{AdvPRP}_{\mathcal{B}}^{\mathsf{PRG}_{2\lambda}}[1] \notag \\
& \qquad\qquad + \mathsf{AdvPRP}^{\mathsf{LeafCommit}}[1] \Big). \tag{22}
\end{align}
\]

We next randomize the two \(\mathsf{H}_1\) outputs used to obtain \(\mathsf{com}\). Let

\[
X_0 := \mathsf{com}_{0,0} \Vert \cdots \Vert \mathsf{com}_{0,N_0-1}.
\]

In \(\mathsf{G}_2^{\mathsf{hit}}\), the value \(\mathsf{com}_{0,0}\) is uniformly random, so \(X_0\) has at least \(2\lambda\) bits of min-entropy. Define \(\mathsf{G}_2^{\prime,\mathsf{hit}}\) by sampling \(h_0\) independently uniformly at random and reprogramming \(\mathsf{H}_1\) at \(X_0\) consistently. By Proposition 1 of [GHHM21],

\[
\left\lvert \Pr[\mathsf{G}_2^{\mathsf{hit}} = 1] - \Pr[\mathsf{G}_2^{\prime,\mathsf{hit}} = 1] \right\rvert \le \frac{3}{2} \sqrt{Q_1} \, 2^{-\lambda}.
\]

<!-- PDF page 136 -->

Let

\[
Y := h_0 \Vert \cdots \Vert h_{\tau-1} .
\]

In \(\mathsf{G}_2^{\prime,\mathsf{hit}}\), \(h_0\) is uniformly random and independent, so \(Y\) likewise has \(2\lambda\) bits of min-entropy. Define \(\mathsf{G}_2^{\prime\prime,\mathsf{hit}}\) by additionally sampling \(\mathsf{com}\) independently uniformly at random and reprogramming \(\mathsf{H}_1\) at \(Y\) consistently. Again by Proposition 1 of [GHHM21],

\[
\left\lvert \Pr[\mathsf{G}_2^{\prime,\mathsf{hit}} = 1] - \Pr[\mathsf{G}_2^{\prime\prime,\mathsf{hit}} = 1] \right\rvert \le \frac{3}{2}\sqrt{Q_1}\, 2^{-\lambda} .
\]

It remains to bound the hit probability in \(\mathsf{G}_2^{\prime\prime,\mathsf{hit}}\). Write

\[
L = L_0 L_1 \ldots L_{Q_{\mathsf{com}}-1} ,
\]

and write \(L_i^{\mathsf{com}}\) for the subregister containing the \(\mathsf{com}\)-component of the \(i\)-th guess. For fixed \(\mathsf{com}\), the projector corresponding to the 1 outcome of the coarse measurement is upper-bounded in the Loewner order as<sup>28</sup>

\[
P_{1,\mathsf{com}}^{\mathsf{com}} \le \sum_{i=0}^{Q_{\mathsf{com}}-1} \lvert \mathsf{com} \rangle\langle \mathsf{com} \rvert_{L_i^{\mathsf{com}}} \otimes \mathbb{1}_{(L_i^{\mathsf{com}})^c} .
\]

Taking the expectation over the uniformly random \(\mathsf{com}\) gives

\[
\mathbb{E}_{\mathsf{com} \leftarrow \{0,1\}^{2\lambda}} P_{1,\mathsf{com}}^{\mathsf{com}} \le \frac{Q_{\mathsf{com}}}{2^{2\lambda}} \mathbb{1} .
\]

Therefore,

\[
\Pr[\mathsf{G}_2^{\prime\prime,\mathsf{hit}} = 1] \le Q_{\mathsf{com}} \cdot 2^{-2\lambda} ,
\]

and hence

\[
\Pr[\mathsf{G}_2^{\mathsf{hit}} = 1] \le 3\sqrt{Q_1} \cdot 2^{-\lambda} + Q_{\mathsf{com}} \cdot 2^{-2\lambda} .
\]

Combining this with (22) yields

\[
p \le \Pr[\mathsf{G}_0^{\mathsf{hit}} = 1] \le \gamma(\varepsilon/3)^2 .
\]

Finally, inserting this bound into (21), and using \(\gamma \ge 1\), gives

\[
\begin{aligned}
\Pr[\mathsf{G}_0^{\mathsf{unpred}} = 1] &\le \Pr[\mathsf{G}_1^{\mathsf{unpred}} = 1] + 2\sqrt{\gamma\delta} + \gamma\delta \\
&\le \gamma \left( \Pr[\mathsf{G}_1^{\mathsf{unpred}} = 1] + 2\sqrt{\delta} + \delta \right) \\
&\le \gamma \left( \Pr[\mathsf{G}_1^{\mathsf{unpred}} = 1] + \varepsilon \right) ,
\end{aligned}
\]

which proves the claim. \(\square\)

#### 10.11.12 FAEST EUF-CMA \(\Leftarrow\) FAEST EUF-KO

**Theorem 10.53 (FAEST is EUF-CMA secure).** Let \(\mathsf{H}_0, \mathsf{H}_1, \mathsf{H}_2^1, \mathsf{H}_2^2\), \(\mathsf{H}_2^3\), \(\mathsf{H}_4\) and \(\mathsf{H}_5\) be modeled as quantum-accessible random oracles and \(\mathsf{H}_3\) be a PRF. Then for any QPT adversary \(\mathcal{A}\) which makes \(Q_{\mathsf{sig}} \le 2^{64}\) queries to \(\mathcal{O}_{\mathsf{sig}}\) and \(Q_0, Q_1, Q_{2,1}, Q_{2,2}, Q_{2,3}\) and \(Q_5\)

<sup>28</sup>The operator on the right-hand side counts the number of entries whose \(\mathsf{com}\)-component equals \(\mathsf{com}\).

<!-- PDF page 137 -->

queries to \(\mathsf{H}_0, \mathsf{H}_1, \mathsf{H}_2^1\), \(\mathsf{H}_2^2\), \(\mathsf{H}_2^3\) and \(\mathsf{H}_5\), respectively, there exists an EUF-KO adversary \(\mathcal{B}\) such that

\[
\begin{aligned}
\mathsf{AdvEUFCMA}_{\mathcal{A}}^{\mathsf{FAEST}}[Q_{\mathsf{sig}}] \le{}& 2 \cdot \mathsf{AdvEUFKO}_{\mathcal{A}'}^{\mathsf{FAEST}} \\
&+ 2 \cdot Q_{\mathsf{sig}} \cdot \Bigl( \mathsf{AdvPRF}^{\mathsf{H}_3} + \mathsf{AdvPRP}^{\mathsf{PRG}_{\mathsf{root}}}[1] + \lceil \log(L) - 1 \rceil \cdot \mathsf{AdvPRP}^{\mathsf{PRG}_{2\lambda}}[1] \\
&+ 2 \cdot Q_{\mathsf{sig}} \cdot \Bigl( \mathsf{AdvPRP}_{\mathcal{B}_{2,3}}^{\mathsf{leaf}} \Bigr) \\
&+ 2 \cdot Q_{\mathsf{sig}} \cdot \Bigl( \mathsf{AdvPRP}_{\mathcal{B}_{1,1}}^{\mathsf{PRG}_{\mathsf{root}}}[1] + \tau \cdot \Bigl( \lceil \log(L) - 1 \rceil \cdot \mathsf{AdvPRP}_{\mathcal{B}_1}^{\mathsf{PRG}_{2\lambda}}[1] + \mathsf{AdvPRP}_{\mathcal{B}_{2,3}}^{\mathsf{leaf}} \Bigr) \Bigr) \\
&+ 2 \cdot Q_{\mathsf{sig}} \cdot 3 \sqrt{\lceil \log(L) \rceil \cdot \mathsf{AdvPRP}_{\mathcal{B}}^{\mathsf{PRG}_{2\lambda}}[1] + \mathsf{AdvPRP}_{\mathcal{B}_{2,3}}^{\mathsf{leaf}} + 3\sqrt{Q_1} \cdot 2^{-\lambda} + Q_{\mathsf{com}} \cdot 2^{-2\lambda}} \\
&+ \frac{(Q_2^0 + Q_2^1 + 3)^2}{2^{2\lambda}} \\
&+ \frac{3}{2} \cdot \sqrt{\frac{Q_{\mathsf{sig}} + Q_{2,2}}{2^{8\lambda+64}}} + \frac{3}{2} \sqrt{\frac{Q_{\mathsf{sig}} + Q_{2,3}}{2^{3\lambda+64}}} \Biggr) \\
&+ 2 n_{\mathsf{mult}} \cdot 8 \cdot \left( 2^{-\lambda} + \frac{3}{2} \sqrt{\frac{Q_5 + n_{\mathsf{mult}} Q_{\mathsf{sig}}}{2^{128+\lambda}}} \right) \\
&+ 2 \Biggl( 2^{-\lambda} + Q_{\mathsf{sig}} 2^{-\lambda} + Q_{\mathsf{sig}} \cdot \sqrt{\lambda \cdot n_{\mathsf{mult}} \cdot Q_5 \cdot 2^{-(128+\lambda)}} + \lambda \bigl( 2 n_{\mathsf{mult}} \cdot Q_{\mathsf{sig}}^2 \bigr) 2^{-(128+\lambda)} \Biggr)
\end{aligned}
\]

where again \(\mathsf{AdvPRP}^{\mathsf{LeafCommit}}\) for \(\mathsf{AdvPRP}^{\mathsf{PRG}_{4\lambda}}\) in FAEST, and \(\mathsf{AdvPRP}^{\mathsf{PRG}_{2\lambda}}\) in FAEST-EM.

*Proof.* We follow the same sequence of game hops as in the proof of Theorem 10.42, excluding game \(\mathsf{G}_{11}\). We only prove bounds for game hops where they differ from the classical ones beyond advantage terms now being defined with respect to quantum algorithms, and show how to finish the reduction without \(\mathsf{G}_{11}\).

\(\mathsf{G}_3\): In \(\mathsf{G}_3\), the quantum-accessible random oracle is simulated using the compressed oracle technique [Zha19]. Upon a query to \(\mathcal{O}_{\mathsf{sig}}\), \(\mathsf{chall}_1 \in \{0,1\}^{8\lambda+64}\) is sampled at random. When \(\mathcal{O}_{\mathsf{sig}}\) is about to query \(\mathsf{H}_2^1\) on \(\mu \Vert \mathsf{com} \Vert \boldsymbol{c}_1 \Vert \ldots \Vert \boldsymbol{c}_{\tau-1} \Vert \mathbf{c}_{\mathsf{mult}} \Vert \mathsf{iv}^{\mathsf{pre}}\), a two-outcome measurement is applied to the compressed oracle database to test whether it contains an entry with this input. If yes, abort, else program \(\mathsf{H}_2^1\) to output \(\mathsf{chall}_1\) on this input. We argue indistinguishability by reduction to unpredictability as stated in Lemma 10.52. We use a hybrid argument, where \(\mathsf{G}_{3,i}\) implements measurement and abort only for the first \(i\) queries to \(\mathcal{O}_{\mathsf{sig}}\). Clearly, \(\mathsf{G}_{3,0} = \mathsf{G}_2\) and \(\mathsf{G}_{3,Q_{\mathsf{sig}}} = \mathsf{G}_3\). Moreover, \(\mathsf{G}_{3,i-1}\) and \(\mathsf{G}_{3,i}\) only differ in the \(i\)-th \(\mathcal{O}_{\mathsf{sig}}\) query. The \(i\)-th reduction \(\mathcal{A}_{\mathsf{unpred},i}\) to quantum-list unpredictability plays unpredictability game in Lemma 10.52 such that it emulates \(\mathsf{G}_{3,i}\), except that for the \(i\)-th \(\mathcal{O}_{\mathsf{sig}}\)-query, it outputs its current state and the subregisters of all compressed oracle database input registers corresponding to the commitments. It then receives \((\mathsf{com}, \mathbf{c}_1, \ldots, \mathbf{c}_{\tau-1})\) and \(\mathsf{iv}^{\mathsf{pre}}\) from the unpredictability experiment (instead of running \(\mathsf{VOLECommit}\) and sampling \(\mathsf{iv}^{\mathsf{pre}}\) itself), and then continues from there. By construction, \(\mathsf{G}_{3,i-1} = 1 \iff \mathsf{ExpQUnpred}_{0,\mathcal{A}_{\mathsf{unpred}}}^{\mathsf{VOLECommit},\hat{\ell},\mathtt{param},\mathtt{param}_{\mathsf{VOLE}}} = 1\) and \(\mathsf{G}_{3,i} = 1 \iff \mathsf{ExpQUnpred}_{1,\mathcal{A}_{\mathsf{unpred},i}}^{\mathsf{VOLECommit},\hat{\ell},\mathtt{param},\mathtt{param}_{\mathsf{VOLE}}} = 1\). Thus, from Lemma 10.52 and a hybrid argument we get

\[
\begin{aligned}
\Pr[\mathsf{G}_3 = 1] \le{}& e^{Q_{\mathsf{sig}} \cdot (4 \lceil \log(L) \rceil \beta^2 + 16 \beta^2)/2^{128}} \cdot \Bigl( \Pr[\mathsf{G}_1 = 1] \\
&+ Q_{\mathsf{sig}} \cdot 3 \sqrt{\lceil \log(L) \rceil \cdot \mathsf{AdvPRP}_{\mathcal{B}}^{\mathsf{PRG}_{2\lambda}}[1] + \mathsf{AdvPRP}^{\mathsf{LeafCommit}}[1] + 3\sqrt{Q_1} \cdot 2^{-\lambda} + Q_{\mathsf{com}} \cdot 2^{-2\lambda}} \Biggr)
\end{aligned}
\tag{23}
\]

<!-- PDF page 138 -->

\(\mathsf{G}_4\),\(\mathsf{G}_5\)&\(\mathsf{G}_6\): For \(\mathsf{G}_4\), \(\mathsf{G}_5\), and \(\mathsf{G}_6\), instead of adding an abort condition, we just reprogram \(\mathsf{H}_2^2\) and \(\mathsf{H}_2^3\) to the randomly sampled values for \(\mathsf{chall}_2\) and \(\mathsf{chall}_3\), and the reprogramming in Equation (9) is also done without abort condition. By the adaptive reprogramming lemma (Proposition 1 in [GHHM21]) we get

\[
\Pr[\mathsf{G}_3 = 1] \le \Pr[\mathsf{G}_4 = 1] + \frac{3}{2} \cdot Q_{\mathsf{sig}} \cdot \sqrt{\frac{Q_{\mathsf{sig}} + Q_{2,2}}{2^{8\lambda+64}}} ,
\]

\[
\Pr[\mathsf{G}_4 = 1] \le \Pr[\mathsf{G}_5 = 1] + \frac{3}{2} Q_{\mathsf{sig}} \cdot \sqrt{\frac{Q_{\mathsf{sig}} + Q_{2,3}}{2^{3\lambda+64}}} ,
\]

and

\[
\begin{aligned}
\Pr[\mathsf{G}_5 = 1] \le{}& e^{Q_{\mathsf{sig}} \cdot (\beta_{\mathsf{root}}^2 + 4\tau \lceil \log(L)-1 \rceil \beta^2 + \tau a_{\mathsf{leaf}}^2)/2^{128}} \cdot \Bigl( \Pr[\mathsf{G}_6 = 1] + \\
& Q_{\mathsf{sig}} \mathsf{AdvPRP}_{\mathcal{B}_{1,1}}^{\mathsf{PRG}_{\mathsf{root}}}[1] + Q_{\mathsf{sig}} \cdot \tau \cdot \Bigl( \lceil \log(L) - 1 \rceil \cdot \mathsf{AdvPRP}_{\mathcal{B}_1}^{\mathsf{PRG}_{2\lambda}}[1] + \mathsf{AdvPRP}_{\mathcal{B}_{2,3}}^{\mathsf{leaf}} \Bigr) \\
&+ 2^{-\lambda} + Q_{\mathsf{sig}} 2^{-\lambda} + Q_{\mathsf{sig}} \cdot \sqrt{K_{\max} \cdot n_{\mathsf{mult}} \cdot Q_5 \cdot 2^{-(128+\lambda)}} + \lambda \bigl( 2 n_{\mathsf{mult}} \cdot Q_{\mathsf{sig}}^2 \bigr) 2^{-(128+\lambda)} \Bigr)
\end{aligned}
\]

Now consider the candidate forgery that the adversary outputs in game \(\mathsf{G}_9\). We now define two adversaries, an EUF-KO adversary \(\mathcal{B}\) and a multi-target pre-image finding adversary \(\mathcal{C}\) as follows. Both adversaries simulate \(\mathcal{A}\) playing game \(\mathsf{G}_9\). \(\mathcal{B}\) simulates the reprogramming performed by \(\mathsf{G}_9\) internally. \(\mathcal{C}\) also simulates the reprogramming performed by \(\mathsf{G}_9\) internally, but uses pre-image challenges in place of randomly sampled values for reprogramming. Once \(\mathcal{A}\) has finished, \(\mathcal{C}\) runs \(\mathsf{FAEST}.\mathsf{Verify}\) on \(\mathcal{A}\)’s candidate forgery and outputs any preimage it finds among the queries \(\mathsf{FAEST}.\mathsf{Verify}\) makes. \(\mathcal{D}\) proceeds as \(\mathcal{C}\), but checks if the queries made by \(\mathsf{FAEST}.\mathsf{Verify}\) to \(\mathsf{H}_4\) collide with any query in the compiled lists. Now suppose \(\mathcal{B}\) outputs a candidate forgery that is a successful forgery under the reprogrammed oracle simulated by \(\mathcal{B}\) but invalid under the un-reprogrammed oracle that \(\mathcal{B}\) has access to. Then one of \(\mathsf{H}_2^0\), \(\mathsf{H}_2^1\), \(\mathsf{H}_2^2\) and \(\mathsf{H}_5\) is queried by \(\mathsf{FAEST}.\mathsf{Verify}\) on an input that was reprogrammed by the simulated signature oracle. The input for \(\mathsf{H}_2^0\) includes the message, i.e., it has to be different from all reprogrammed inputs for a valid forgery. There are now three cases left to consider.

1. Suppose \(\mathsf{FAEST}.\mathsf{Verify}\) queries \(\mathsf{H}_2^1\) on a reprogrammed input. Then the forgery message leads to the same value \(\mu\) as one of the signing oracle queries.
2. Suppose \(\mathsf{FAEST}.\mathsf{Verify}\) queries \(\mathsf{H}_2^1\) on a fresh input but \(\mathsf{H}_2^2\) on a reprogrammed input. Then the value \(\mathsf{chall}_1\) recomputed by \(\mathsf{FAEST}.\mathsf{Verify}\) using the fresh \(\mathsf{H}_2^1\)-query coincides with one generated in a signing query.
3. Suppose \(\mathcal{C}\) fails but \(\mathsf{FAEST}.\mathsf{Verify}\) queries \(\mathsf{H}_5\) on a reprogrammed input. After \(\mathsf{G}_3\), the values \(\mathbf{u}^j\) used in the \(j\)th signing query are uniformly random for all \(j\). The proof of the adaptive reprogramming lemma of [GHHM21] actually shows a bound on the trace distance of the joint state of the adversary and the compressed oracle with and without reprogramming. From this bound, it is easy to conclude that from the point of view of the adversary, \(\mathbf{u}^j\) is still within \(\frac{3}{2}\sqrt{\frac{Q_5 + n_{\mathsf{mult}} Q_{\mathsf{sig}}}{2^{128+\lambda}}}\) total variational distance from uniform and thus has at least \(-\log \left( 2^{-\lambda} + \frac{3}{2}\sqrt{\frac{Q_5 + n_{\mathsf{mult}} Q_{\mathsf{sig}}}{2^{128+\lambda}}} \right)\) bits of min-entropy. Additionally, by the analysis of \(\mathsf{G}_{11}\) in the proof of Theorem 10.42, the maximum number of signing queries that have the same \(iv\) as the forgery is upper-bounded by 7 except with probability \(2^{-\lambda}\). By a union bound, this event thus happens with at most probability \(n_{\mathsf{mult}} \cdot 7 \cdot \left( 2^{-\lambda} + \frac{3}{2}\sqrt{\frac{Q_5 + n_{\mathsf{mult}} Q_{\mathsf{sig}}}{2^{128+\lambda}}} \right) + 2^{-\lambda} \le n_{\mathsf{mult}} \cdot 8 \cdot \left( 2^{-\lambda} + \frac{3}{2}\sqrt{\frac{Q_5 + n_{\mathsf{mult}} Q_{\mathsf{sig}}}{2^{128+\lambda}}} \right)\) as the value \(e\) in the input of \(\mathsf{H}_5\) separates the domains of the different queries made in one call of \(\mathsf{VOLECommit}\) or \(\mathsf{VOLEReconstruct}\).

<!-- PDF page 139 -->

As the pre-image finding challenges are uniformly random, we can consider \(\mathcal{A}\), \(\mathcal{B}\), \(\mathcal{C}\) and \(\mathcal{D}\) in the same probability space. Due to the considerations above we get the equation

\[
\Pr[\mathsf{G}_9 = 1] \le \mathsf{AdvEUFKO}_{\mathcal{B}} + \Pr[\mathcal{C} \text{ succeeds}] + n_{\mathsf{mult}} \cdot 8 \cdot \left( 2^{-\lambda} + \frac{3}{2}\sqrt{\frac{Q_5 + n_{\mathsf{mult}} Q_{\mathsf{sig}}}{2^{128+\lambda}}} \right) .
\]

Using a standard bound [HRS16], we have

\[
\Pr[\mathcal{C} \text{ succeeds}] \le Q_{\mathsf{sig}} \frac{(Q_2^0 + Q_2^1 + 3)^2}{2^{2\lambda}} .
\]

Here we have added 1 to the query numbers for \(\mathsf{H}_2^0\), \(\mathsf{H}_2^1\) to account for the fact that \(\mathcal{C}\) runs \(\mathsf{FAEST}.\mathsf{Verify}\). Collecting all loss terms, including the ones from the games hops that are identical to Theorem 10.42, we get the desired bound. \(\square\)

We can now combine the above to get the EUF-CMA security of FAEST in the QROM. The part of the corollary below that is about FAEST is a restatement of **??**.

**Corollary 10.54 (FAEST is EUF-CMA secure in the QROM).** Let \(\mathsf{H}_0, \mathsf{H}_1, \mathsf{H}_2^0, \mathsf{H}_2^1, \mathsf{H}_2^2, \mathsf{H}_2^3\), \(\mathsf{H}_4\) and \(\mathsf{H}_5\) be modeled as quantum-accessible random oracles and \(\mathsf{H}_3\) be a PRF. Then for any QPT adversary \(\mathcal{A}\) which makes \(Q_{\mathsf{sig}} \le 2^{64}\) queries to \(\mathcal{O}_{\mathsf{sig}}\) and \(Q_0, Q_1, Q_{2,0}, Q_{2,1}, Q_{2,2}, Q_{2,3}, Q_4\) and \(Q_5\) queries to \(\mathsf{H}_0, \mathsf{H}_1, \mathsf{H}_2^0, \mathsf{H}_2^1, \mathsf{H}_2^2, \mathsf{H}_2^3, \mathsf{H}_4\) and \(\mathsf{H}_5\), respectively, there exists an EUF-KO adversary \(\mathcal{B}\) such that

\[
\begin{aligned}
\mathsf{AdvEUFCMA}_{\mathcal{A}}^{\mathsf{FAEST}}[Q_{\mathsf{sig}}] \le{}& 2 \cdot \mathsf{AdvEUFKO}_{\mathcal{B}}^{\mathsf{FAEST}} + 2 \cdot Q_{\mathsf{sig}} \cdot \mathsf{AdvPRF}^{\mathsf{H}_3} \\
&+ 2 \cdot Q_{\mathsf{sig}} \cdot 3 \sqrt{\lceil \log(L) \rceil \cdot \mathsf{AdvPRP}^{\mathsf{PRG}_{2\lambda}}[1] + \mathsf{AdvPRP}^{\mathsf{LeafCommit}}[1] + 3\sqrt{Q_1} \cdot 2^{-\lambda} + Q_{2,1} \cdot 2^{-2\lambda}} \\
&+ 2 \cdot Q_{\mathsf{sig}} \cdot \Bigl( \mathsf{AdvPRP}_{\mathcal{B}_{1,1}}^{\mathsf{PRG}_{\mathsf{root}}}[1] + \tau \cdot \bigl( \lceil \log(L) - 1 \rceil \cdot \mathsf{AdvPRP}_{\mathcal{B}_1}^{\mathsf{PRG}_{2\lambda}}[1] + \mathsf{AdvPRP}_{\mathcal{B}_{2,3}}^{\mathsf{leaf}} \bigr) \Bigr) \\
&+ 2 \cdot Q_{\mathsf{sig}} \cdot \left( \frac{(Q_{2,0} + Q_{2,1} + 3)^2}{2^{2\lambda}} + \frac{3}{2}\sqrt{\frac{Q_{\mathsf{sig}} + Q_{2,2}}{2^{8\lambda+64}}} + \frac{3}{2}\sqrt{\frac{Q_{\mathsf{sig}} + Q_{2,3}}{2^{3\lambda+64}}} \right) \\
&+ 2 \cdot n_{\mathsf{mult}} \cdot 8 \cdot \left( 2^{-\lambda} + \frac{3}{2}\sqrt{\frac{Q_5 + n_{\mathsf{mult}} Q_{\mathsf{sig}}}{2^{128+\lambda}}} \right) \\
&+ 2 \cdot \left( 2^{-\lambda} + Q_{\mathsf{sig}} \, 2^{-\lambda} + \frac{3}{2} Q_{\mathsf{sig}} \sqrt{\lambda \cdot n_{\mathsf{mult}} \cdot Q_5 \cdot 2^{-(128+\lambda)}} + 2\lambda \cdot n_{\mathsf{mult}} \cdot Q_{\mathsf{sig}}^2 2^{-(128+\lambda)} \right) .
\end{aligned}
\]

Furthermore,

\[
\mathsf{AdvEUFKO}_{\mathcal{B}}^{\mathsf{FAEST}} \le \frac{1}{1 - \frac{\mathsf{dom}(\mathsf{OWF})}{\mathsf{cod}(\mathsf{OWF})}} \cdot \Bigl( 10(\tau+1) Q^3 \cdot 2^{-2\lambda} + 10 Q^2 (\tau + d_{\mathsf{zk}}) \cdot 2^{-\lambda} + \mathsf{AdvPRG}_{\mathcal{B}_1}^{\mathsf{OWF}} \Bigr) .
\]

For FAEST-EM, the same EUF-CMA bound holds with FAEST replaced by FAEST-EM and with the corresponding variant-dependent leaf advantages. Moreover, there exists a QROM adversary \(\mathcal{C}\) against the almost injectivity of \(\mathsf{PRG}\) such that

\[
\mathsf{AdvEUFKO}_{\mathcal{B}}^{\mathsf{FAEST\text{-}EM}} \le \frac{1}{1 - \frac{\mathsf{dom}(\mathsf{OWF})}{\mathsf{cod}(\mathsf{OWF})}} \cdot \Bigl( 10(\tau+1) Q^3 \cdot 2^{-2\lambda} + 10 Q^2 \tau \cdot 2^{-\lambda} + \mathsf{AdvPRG}_{\mathcal{B}_1}^{\mathsf{OWF}} + \mathsf{AdvOivInj}_{\mathcal{C}}^{\mathsf{PRG}_{2\lambda}}[L] \Bigr) .
\]

Here,

\[
Q = Q_0 + Q_1 + Q_{2,0} + Q_{2,1} + Q_{2,2} + Q_{2,3} + Q_4 + (\tau+4) Q_{\mathsf{sig}} + 3\tau + d_{\mathsf{zk}} + 19,
\]

and we write \(\mathsf{AdvPRP}^{\mathsf{LeafCommit}}\) for \(\mathsf{AdvPRP}^{\mathsf{PRG}_{4\lambda}}\) in FAEST and \(\mathsf{AdvPRP}^{\mathsf{PRG}_{2\lambda}}\) in FAEST-EM; the variant-dependent \(\mathsf{AdvPRP}^{\mathsf{leaf}}\) term is as defined in Lemma 10.51.

<!-- PDF page 140 -->

*Remark 10.55.* We have chosen to instantiate all random oracles via domain separation to facilitate the proof of Lemma 10.49 in its relatively simple form. A tighter bound differentiating between the query number of the different random oracles instead of upper-bounding by the sum can be obtained by proving a straightforward, albeit tedious, generalization of Lemma 10.44 to multiple distinct quantum-accessible random oracles and applying it to improve Lemma 10.49.

## 11 Advantages and Limitations

### 11.1 Advantages

**Minimal security assumptions.** FAEST uses only symmetric primitives, with security relying on the already standard assumptions about the one-wayness and pseudorandomness of AES, and collision-resistance and random oracle-like properties of the SHA3 hash function family. In particular, FAEST does not need any structured or novel assumptions, and is fairly straightforward to analyze against concrete attacks.

**Good, general-purpose performance.** Overall, FAEST has good performance across public key and signature sizes, signing speed and verification speed. This makes it a strong candidate for general-purpose use, for instance, in real-time protocols like TLS as well as more static use-cases like code signing. Compared with hash-based signatures like SPHINCS+, based on similarly conservative assumptions, FAEST enjoys much faster signing and smaller signatures.

**Small (key+signature) sizes.** FAEST has very small keys, with secret keys of size 16–32 bytes and public keys 32–64 bytes. This makes the *combined size* of a public key and signature fairly small, for example, just 3498 bytes for FAEST-EM-128s, smaller than the 3732 bytes of the lattice-based scheme ML-DSA-44 (Dilithium2). This metric is particularly important to optimize in applications like certificates.

**Modularity.** FAEST uses a modular design with several independent building blocks. The PRGs or hash functions can easily be swapped out with alternatives that may improve performance, or security in case of an unexpected weakness in one of the primitives. Moreover, using one-way functions other than AES in the zero-knowledge proof system can lead to different tradeoffs in terms of performance and assumptions.

**Performance trade-offs.** FAEST provides a large amount of flexibility in terms of different parameters settings. While this document only specifies two parameter settings for each security level, further choices are possible that give a larger range of performance tradeoffs between signature size and signing/verification speed.

**Security proof.** FAEST has a security proof in the ROM and the QROM, via a reduction to the security of the underlying primitives. Since both proofs are almost tight, except for a multiplicative loss in the number of signing queries, this provides strong evidence of security for FAEST.

### 11.2 Limitations

**Verification speed.** Despite the overall good performance, FAEST has slightly slower verification compared with SPHINCS+, which may make it less desirable in applications

<!-- PDF page 141 -->

where verification is performed much more often than signing. However, this is less significant compared with the improvements in both signing time and signature size.

**Signature sizes.** While FAEST signatures are very small amongst signature schemes based on symmetric primitives, they are still somewhat larger than lattice-based signature schemes like Dilithium and FALCON. This may make it less suitable in a setting where transmitting signatures is the bottleneck in a network.

## References

ABKM22. Gorjan Alagic, Chen Bai, Jonathan Katz, and Christian Majenz. Post-quantum security of the Even-Mansour cipher. In Orr Dunkelman and Stefan Dziembowski, editors, *EUROCRYPT 2022, Part III*, volume 13277 of *LNCS*, pages 458–487. Springer, Cham, May / June 2022.

AES01. Advanced Encryption Standard (AES). National Institute of Standards and Technology, NIST FIPS PUB 197, U.S. Department of Commerce, November 2001.

AHJ<sup>+</sup>23. Carlos Aguilar Melchor, Andreas Hülsing, David Joseph, Christian Majenz, Eyal Ronen, and Dongze Yue. SDitH in the QROM. In Jian Guo and Ron Steinfeld, editors, *ASIACRYPT 2023, Part VII*, volume 14444 of *LNCS*, pages 317–350. Springer, Singapore, December 2023.

BBD<sup>+</sup>23. Carsten Baum, Lennart Braun, Cyprien Delpech de Saint Guilhem, Michael Klooß, Emmanuela Orsini, Lawrence Roy, and Peter Scholl. Publicly verifiable zero-knowledge and post-quantum signatures from VOLE-in-the-head. In Helena Handschuh and Anna Lysyanskaya, editors, *CRYPTO 2023, Part V*, volume 14085 of *LNCS*, pages 581–615. Springer, Cham, August 2023.

BCG<sup>+</sup>19. Elette Boyle, Geoffroy Couteau, Niv Gilboa, Yuval Ishai, Lisa Kohl, Peter Rindal, and Peter Scholl. Efficient two-round OT extension and silent non-interactive secure computation. In Lorenzo Cavallaro, Johannes Kinder, XiaoFeng Wang, and Jonathan Katz, editors, *ACM CCS 2019*, pages 291–308. ACM Press, November 2019.

BCGI18. Elette Boyle, Geoffroy Couteau, Niv Gilboa, and Yuval Ishai. Compressing vector OLE. In David Lie, Mohammad Mannan, Michael Backes, and XiaoFeng Wang, editors, *ACM CCS 2018*, pages 896–912. ACM Press, October 2018.

BCS16. Eli Ben-Sasson, Alessandro Chiesa, and Nicholas Spooner. Interactive oracle proofs. In Martin Hirt and Adam D. Smith, editors, *TCC 2016-B, Part II*, volume 9986 of *LNCS*, pages 31–60. Springer, Berlin, Heidelberg, October / November 2016.

BDEZ12. Razvan Barbulescu, Jérémie Detrey, Nicolas Estibals, and Paul Zimmermann. Finding optimal formulae for bilinear maps. In *Arithmetic of Finite Fields (WAIFI 2012)*, volume 7369 of *LNCS*, pages 168–186. Springer, 2012.

BDF11. Charles Bouillaguet, Patrick Derbez, and Pierre-Alain Fouque. Automatic search of attacks on round-reduced AES and applications. In Phillip Rogaway, editor, *CRYPTO 2011*, volume 6841 of *LNCS*, pages 169–187. Springer, Berlin, Heidelberg, August 2011.

BDK<sup>+</sup>21. Carsten Baum, Cyprien Delpech de Saint Guilhem, Daniel Kales, Emmanuela Orsini, Peter Scholl, and Greg Zaverucha. Banquet: Short and fast signatures from AES. In Juan Garay, editor, *PKC 2021, Part I*, volume 12710 of *LNCS*, pages 266–297. Springer, Cham, May 2021.

BGI14. Elette Boyle, Shafi Goldwasser, and Ioana Ivan. Functional signatures and pseudorandom functions. In Hugo Krawczyk, editor, *PKC 2014*, volume 8383 of *LNCS*, pages 501–519. Springer, Berlin, Heidelberg, March 2014.

BJKS94. Jürgen Bierbrauer, Thomas Johansson, Gregory Kabatianskii, and Ben Smeets. On families of hash functions via geometric codes and concatenation. In Douglas R. Stinson, editor, *CRYPTO’93*, volume 773 of *LNCS*, pages 331–342. Springer, Berlin, Heidelberg, August 1994.

BKR11. Andrey Bogdanov, Dmitry Khovratovich, and Christian Rechberger. Biclique cryptanalysis of the full AES. In Dong Hoon Lee and Xiaoyun Wang, editors, *ASIACRYPT 2011*, volume 7073 of *LNCS*, pages 344–371. Springer, Berlin, Heidelberg, December 2011.

BMRS21. Carsten Baum, Alex J. Malozemoff, Marc B. Rosen, and Peter Scholl. Mac’n’cheese: Zero-knowledge proofs for boolean and arithmetic circuits with nested disjunctions. In Tal Malkin and Chris Peikert, editors, *CRYPTO 2021, Part IV*, volume 12828 of *LNCS*, pages 92–122, Virtual Event, August 2021. Springer, Cham.

BR19a. Navid Ghaedi Bardeh and Sondre Rønjom. The exchange attack: How to distinguish six rounds of AES with \(2^{88.2}\) chosen plaintexts. In Steven D. Galbraith and Shiho Moriai, editors, *ASIACRYPT 2019, Part III*, volume 11923 of *LNCS*, pages 347–370. Springer, Cham, December 2019.

<!-- PDF page 142 -->

BR19b. Navid Ghaedi Bardeh and Sondre Rønjom. Practical attacks on reduced-round AES. In Johannes Buchmann, Abderrahmane Nitaj, and Tajje eddine Rachidi, editors, *AFRICACRYPT 19*, volume 11627 of *LNCS*, pages 297–310. Springer, Cham, July 2019.

BR22. Navid Ghaedi Bardeh and Vincent Rijmen. New key-recovery attack on reduced-round AES. *IACR Trans. Symm. Cryptol.*, 2022(2):43–62, 2022.

BW13. Dan Boneh and Brent Waters. Constrained pseudorandom functions and their applications. In Kazue Sako and Palash Sarkar, editors, *ASIACRYPT 2013, Part II*, volume 8270 of *LNCS*, pages 280–300. Springer, Berlin, Heidelberg, December 2013.

CCH<sup>+</sup>18. Ran Canetti, Yilei Chen, Justin Holmgren, Alex Lombardi, Guy N. Rothblum, and Ron D. Rothblum. Fiat-Shamir from simpler assumptions. Cryptology ePrint Archive, Report 2018/1004, 2018.

CDG<sup>+</sup>17. Melissa Chase, David Derler, Steven Goldfeder, Claudio Orlandi, Sebastian Ramacher, Christian Rechberger, Daniel Slamanig, and Greg Zaverucha. Post-quantum zero-knowledge and signatures from symmetric-key primitives. In Bhavani M. Thuraisingham, David Evans, Tal Malkin, and Dongyan Xu, editors, *ACM CCS 2017*, pages 1825–1842. ACM Press, October / November 2017.

CFHL21. Kai-Min Chung, Serge Fehr, Yu-Hsuan Huang, and Tai-Ning Liao. On the compressed-oracle technique, and post-quantum security of proofs of sequential work. In Anne Canteaut and François-Xavier Standaert, editors, *EUROCRYPT 2021, Part II*, volume 12697 of *LNCS*, pages 598–629. Springer, Cham, October 2021.

CW79. Larry Carter and Mark N. Wegman. Universal classes of hash functions. *J. Comput. Syst. Sci.*, 18(2):143–154, 1979.

CY24. Alessandro Chiesa and Eylon Yogev. *Building Cryptographic Proofs from Hash Functions*. self-published, 2024.

DFJ13. Patrick Derbez, Pierre-Alain Fouque, and Jérémy Jean. Improved key recovery attacks on reduced-round AES in the single-key setting. In Thomas Johansson and Phong Q. Nguyen, editors, *EUROCRYPT 2013*, volume 7881 of *LNCS*, pages 371–387. Springer, Berlin, Heidelberg, May 2013.

Dia22. Benjamin E. Diamond. On the security of KOS. Cryptology ePrint Archive, Report 2022/1371, 2022.

DIO21. Samuel Dittmer, Yuval Ishai, and Rafail Ostrovsky. Line-point zero knowledge and its applications. In *2nd Conference on Information-Theoretic Cryptography (ITC 2021)*. Schloss Dagstuhl-Leibniz-Zentrum für Informatik, 2021.

DKR<sup>+</sup>22. Christoph Dobraunig, Daniel Kales, Christian Rechberger, Markus Schofnegger, and Greg Zaverucha. Shorter signatures based on tailor-made minimalist symmetric-key crypto. In Heng Yin, Angelos Stavrou, Cas Cremers, and Elaine Shi, editors, *ACM CCS 2022*, pages 843–857. ACM Press, November 2022.

DKS12. Orr Dunkelman, Nathan Keller, and Adi Shamir. Minimalism in cryptography: The Even-Mansour scheme revisited. In David Pointcheval and Thomas Johansson, editors, *EUROCRYPT 2012*, volume 7237 of *LNCS*, pages 336–354. Springer, Berlin, Heidelberg, April 2012.

DN19. Itai Dinur and Niv Nadler. Multi-target attacks on the Picnic signature scheme and related protocols. In Yuval Ishai and Vincent Rijmen, editors, *EUROCRYPT 2019, Part III*, volume 11478 of *LNCS*, pages 699–727. Springer, Cham, May 2019.

DR02. Joan Daemen and Vincent Rijmen. *The design of Rijndael: AES — the Advanced Encryption Standard*. Springer-Verlag, 2002.

EM97. Shimon Even and Yishay Mansour. A construction of a cipher from a single pseudorandom permutation. *Journal of Cryptology*, 10(3):151–162, June 1997.

FS87. Amos Fiat and Adi Shamir. How to prove yourself: Practical solutions to identification and signature problems. In Andrew M. Odlyzko, editor, *CRYPTO’86*, volume 263 of *LNCS*, pages 186–194. Springer, Berlin, Heidelberg, August 1987.

GGM84. Oded Goldreich, Shafi Goldwasser, and Silvio Micali. How to construct random functions (extended abstract). In *25th FOCS*, pages 464–479. IEEE Computer Society Press, October 1984.

GHHM21. Alex B. Grilo, Kathrin Hövelmanns, Andreas Hülsing, and Christian Majenz. Tight adaptive reprogramming in the QROM. In Mehdi Tibouchi and Huaxiong Wang, editors, *ASIACRYPT 2021, Part I*, volume 13090 of *LNCS*, pages 637–667. Springer, Cham, December 2021.

GLNP15. Shay Gueron, Yehuda Lindell, Ariel Nof, and Benny Pinkas. Fast garbling of circuits under standard assumptions. In Indrajit Ray, Ninghui Li, and Christopher Kruegel, editors, *ACM CCS 2015*, pages 567–578. ACM Press, October 2015.

GRR17. Lorenzo Grassi, Christian Rechberger, and Sondre Rønjom. A new structural-differential property of 5-round AES. In Jean-Sébastien Coron and Jesper Buus Nielsen, editors, *EUROCRYPT 2017, Part II*, volume 10211 of *LNCS*, pages 289–317. Springer, Cham, April / May 2017.

<!-- PDF page 143 -->

HRS16. Andreas Hülsing, Joost Rijneveld, and Fang Song. Mitigating multi-target attacks in hash-based signatures. In Chen-Mou Cheng, Kai-Min Chung, Giuseppe Persiano, and Bo-Yin Yang, editors, *PKC 2016, Part I*, volume 9614 of *LNCS*, pages 387–416. Springer, Berlin, Heidelberg, March 2016.

IKNP03. Yuval Ishai, Joe Kilian, Kobbi Nissim, and Erez Petrank. Extending oblivious transfers efficiently. In Dan Boneh, editor, *CRYPTO 2003*, volume 2729 of *LNCS*, pages 145–161. Springer, Berlin, Heidelberg, August 2003.

IKOS07. Yuval Ishai, Eyal Kushilevitz, Rafail Ostrovsky, and Amit Sahai. Zero-knowledge from secure multiparty computation. In David S. Johnson and Uriel Feige, editors, *39th ACM STOC*, pages 21–30. ACM Press, June 2007.

KOS15. Marcel Keller, Emmanuela Orsini, and Peter Scholl. Actively secure OT extension with optimal overhead. In Rosario Gennaro and Matthew J. B. Robshaw, editors, *CRYPTO 2015, Part I*, volume 9215 of *LNCS*, pages 724–741. Springer, Berlin, Heidelberg, August 2015.

KPTZ13. Aggelos Kiayias, Stavros Papadopoulos, Nikos Triandopoulos, and Thomas Zacharias. Delegatable pseudorandom functions and applications. In Ahmad-Reza Sadeghi, Virgil D. Gligor, and Moti Yung, editors, *ACM CCS 2013*, pages 669–684. ACM Press, November 2013.

KS08. Vladimir Kolesnikov and Thomas Schneider. Improved garbled circuit: Free XOR gates and applications. In Luca Aceto, Ivan Damgård, Leslie Ann Goldberg, Magnús M. Halldórsson, Anna Ingólfsdóttir, and Igor Walukiewicz, editors, *ICALP 2008, Part II*, volume 5126 of *LNCS*, pages 486–498. Springer, Berlin, Heidelberg, July 2008.

KW03. Jonathan Katz and Nan Wang. Efficiency improvements for signature schemes with tight security reductions. In Sushil Jajodia, Vijayalakshmi Atluri, and Trent Jaeger, editors, *ACM CCS 2003*, pages 155–164. ACM Press, October 2003.

LLH20. Zhengrui Li, Sian-Jheng Lin, and Yunghsiang S. Han. On the exact lower bounds of encoding circuit sizes of hamming codes and hadamard codes. In *2020 IEEE International Symposium on Information Theory (ISIT)*, pages 2831–2836, 2020.

Mon05. Peter L. Montgomery. Five, six, and seven-term Karatsuba-like formulae. *IEEE Transactions on Computers*, 54(3):362–369, 2005.

MRZ15. Payman Mohassel, Mike Rosulek, and Ye Zhang. Fast and secure three-party computation: The garbled circuit approach. In Indrajit Ray, Ninghui Li, and Christopher Kruegel, editors, *ACM CCS 2015*, pages 591–602. ACM Press, October 2015.

MS04. Alfred Menezes and Nigel Smart. Security of signature schemes in a multi-user setting. *Designs, Codes and Cryptography*, 33(3):261–274, 2004.

Nao91. Moni Naor. Bit commitment using pseudorandomness. *Journal of Cryptology*, 4(2):151–158, January 1991.

Roy22. Lawrence Roy. SoftSpokenOT: Quieter OT extension from small-field silent VOLE in the minicrypt model. In Yevgeniy Dodis and Thomas Shrimpton, editors, *CRYPTO 2022, Part I*, volume 13507 of *LNCS*, pages 657–687. Springer, Cham, August 2022.

RRR16. Omer Reingold, Guy N. Rothblum, and Ron D. Rothblum. Constant-round interactive proofs for delegating computation. In Daniel Wichs and Yishay Mansour, editors, *48th ACM STOC*, pages 49–62. ACM Press, June 2016.

Ser98. Gadiel Seroussi. Table of low-weight binary irreducible polynomials. Technical Report HPL-98-135, Hewlett Packard Laboratories, 1998. `https://www.hpl.hp.com/techreports/98/HPL-98-135.pdf`.

Sti92. Douglas R. Stinson. Universal hashing and authentication codes. In Joan Feigenbaum, editor, *CRYPTO’91*, volume 576 of *LNCS*, pages 74–85. Springer, Berlin, Heidelberg, August 1992.

TE76. R. E. Twogood and M. P. Ekstrom. An extension of Eklundh’s matrix transposition algorithm and its application in digital image processing. *IEEE Transactions on Computers*, C-25(9):950–952, 1976.

WYKW21. Chenkai Weng, Kang Yang, Jonathan Katz, and Xiao Wang. Wolverine: Fast, scalable, and communication-efficient zero-knowledge proofs for boolean and arithmetic circuits. In *2021 IEEE Symposium on Security and Privacy*, pages 1074–1091. IEEE Computer Society Press, May 2021.

YSWW21. Kang Yang, Pratik Sarkar, Chenkai Weng, and Xiao Wang. QuickSilver: Efficient and affordable zero-knowledge proofs for circuits and polynomials over any field. In Giovanni Vigna and Elaine Shi, editors, *ACM CCS 2021*, pages 2986–3001. ACM Press, November 2021.

ZCD<sup>+</sup>20. Greg Zaverucha, Melissa Chase, David Derler, Steven Goldfeder, Claudio Orlandi, Sebastian Ramacher, Christian Rechberger, Daniel Slamanig, Jonathan Katz, Xiao Wang, Vladmir Kolesnikov, and Daniel Kales. Picnic. Technical report, National Institute of Standards and Technology, 2020. available at `https://csrc.nist.gov/projects/post-quantum-cryptography/post-quantum-cryptography-standardization/round-3-submissions`.

Zha19. Mark Zhandry. How to record quantum queries, and applications to quantum indifferentiability. In Alexandra Boldyreva and Daniele Micciancio, editors, *CRYPTO 2019, Part II*, volume 11693 of *LNCS*, pages 239–268. Springer, Cham, August 2019.

<!-- PDF page 144 -->

## A Details on Finite Fields

### A.1 Finite Field Generator Elements

Below, we specify the generators of \( \mathbb{F}_{2^8} \) we use when lifting to each of the fields \( \mathbb{F}_{2^{128}}, \mathbb{F}_{2^{192}} \) and \( \mathbb{F}_{2^{256}} \) using ByteCombine. We first give the hexadecimal representation in little-endian order, followed by the human-readable polynomial. The generators were obtained using SageMath.

\( \mathbb{F}_{2^{128}} \):

```text
{0x0d, 0xce, 0x60, 0x55, 0xac, 0xe8, 0x3f, 0xa1,
0x1c, 0x9a, 0x97, 0xa9, 0x55, 0x85, 0x3d, 0x05}
```

\[
\begin{aligned}
& z^{122} + z^{120} + z^{117} + z^{116} + z^{115} + z^{114} + z^{112} + z^{111} + z^{106} + z^{104} + z^{102} + z^{100} + \\
& z^{98} + z^{96} + z^{95} + z^{93} + z^{91} + z^{88} + z^{87} + z^{84} + z^{82} + z^{81} + z^{80} + z^{79} + z^{76} + z^{75} + \\
& z^{73} + z^{68} + z^{67} + z^{66} + z^{63} + z^{61} + z^{56} + z^{53} + z^{52} + z^{51} + z^{50} + z^{49} + z^{48} + z^{47} + \\
& z^{46} + z^{45} + z^{43} + z^{39} + z^{37} + z^{35} + z^{34} + z^{30} + z^{28} + z^{26} + z^{24} + z^{22} + z^{21} + z^{15} + \\
& z^{14} + z^{11} + z^{10} + z^{9} + z^{3} + z^{2} + 1
\end{aligned}
\]

\( \mathbb{F}_{2^{192}} \):

```text
{0x63, 0x97, 0x38, 0x6f, 0xd5, 0xa3, 0xc8, 0xcc,
0xea, 0xbd, 0x6e, 0x96, 0x6c, 0xd7, 0x65, 0xe6,
0x62, 0x36, 0x6b, 0x0e, 0x14, 0xc8, 0x0b, 0x31}
```

\[
\begin{aligned}
& z^{189} + z^{188} + z^{184} + z^{179} + z^{177} + z^{176} + z^{175} + z^{174} + z^{171} + z^{164} + z^{162} + z^{155} + \\
& z^{154} + z^{153} + z^{150} + z^{149} + z^{147} + z^{145} + z^{144} + z^{141} + z^{140} + z^{138} + z^{137} + z^{134} + \\
& z^{133} + z^{129} + z^{127} + z^{126} + z^{125} + z^{122} + z^{121} + z^{118} + z^{117} + z^{114} + z^{112} + z^{111} + \\
& z^{110} + z^{108} + z^{106} + z^{105} + z^{104} + z^{102} + z^{101} + z^{99} + z^{98} + z^{95} + z^{92} + z^{90} + z^{89} + \\
& z^{86} + z^{85} + z^{83} + z^{82} + z^{81} + z^{79} + z^{77} + z^{76} + z^{75} + z^{74} + z^{72} + z^{71} + z^{70} + z^{69} + \\
& z^{67} + z^{65} + z^{63} + z^{62} + z^{59} + z^{58} + z^{55} + z^{54} + z^{51} + z^{47} + z^{45} + z^{41} + z^{40} + z^{39} + \\
& z^{38} + z^{36} + z^{34} + z^{32} + z^{30} + z^{29} + z^{27} + z^{26} + z^{25} + z^{24} + z^{21} + z^{20} + z^{19} + z^{15} + \\
& z^{12} + z^{10} + z^{9} + z^{8} + z^{6} + z^{5} + z + 1
\end{aligned}
\]

\( \mathbb{F}_{2^{256}} \):

```text
{0xe7, 0xfe, 0xde, 0x0b, 0x42, 0x88, 0x97, 0x96,
0x67, 0x4e, 0x47, 0xa0, 0x38, 0x8d, 0xd6, 0xbe,
0x6a, 0xe1, 0xf1, 0xf8, 0x45, 0x98, 0x22, 0xdf,
0x33, 0x58, 0xc9, 0x20, 0xcf, 0xa8, 0xc9, 0x04}
```

\[
\begin{aligned}
& z^{250} + z^{247} + z^{246} + z^{243} + z^{240} + z^{239} + z^{237} + z^{235} + z^{231} + z^{230} + z^{227} + z^{226} + \\
& z^{225} + z^{224} + z^{221} + z^{215} + z^{214} + z^{211} + z^{208} + z^{206} + z^{204} + z^{203} + z^{197} + z^{196} + \\
& z^{193} + z^{192} + z^{191} + z^{190} + z^{188} + z^{187} + z^{186} + z^{185} + z^{184} + z^{181} + z^{177} + z^{175} + \\
& z^{172} + z^{171} + z^{166} + z^{162} + z^{160} + z^{159} + z^{158} + z^{157} + z^{156} + z^{155} + z^{151} + z^{150} + \\
& z^{149} + z^{148} + z^{144} + z^{143} + z^{142} + z^{141} + z^{136} + z^{134} + z^{133} + z^{131} + z^{129} + z^{127} + \\
& z^{125} + z^{124} + z^{123} + z^{122} + z^{121} + z^{119} + z^{118} + z^{116} + z^{114} + z^{113} + z^{111} + z^{107} + \\
& z^{106} + z^{104} + z^{101} + z^{100} + z^{99} + z^{95} + z^{93} + z^{86} + z^{82} + z^{81} + z^{80} + z^{78} + z^{75} + \\
& z^{74} + z^{73} + z^{70} + z^{69} + z^{66} + z^{65} + z^{64} + z^{63} + z^{60} + z^{58} + z^{57} + z^{55} + z^{52} + z^{50} + \\
& z^{49} + z^{48} + z^{47} + z^{43} + z^{38} + z^{33} + z^{27} + z^{25} + z^{24} + z^{23} + z^{22} + z^{20} + z^{19} + z^{18} + \\
& z^{17} + z^{15} + z^{14} + z^{13} + z^{12} + z^{11} + z^{10} + z^{9} + z^{7} + z^{6} + z^{5} + z^{2} + z + 1
\end{aligned}
\]

<!-- PDF page 145 -->

### A.2 Affine Layer of S-box as a Function of the Conjugates

For each choice of \( \lambda \in \{128, 192, 256\} \), we define the coefficients \( \zeta_i \in \mathbb{F}_{2^\lambda} \) using the \( \mathbb{F}_{2^8} \) embedding element \( \alpha_8 \in \mathbb{F}_{2^\lambda} \), as follows:

\[
\begin{aligned}
\zeta_0 &= \alpha_8^2 + 1 \\
\zeta_1 &= \alpha_8^3 + 1 \\
\zeta_2 &= \alpha_8^7 + \alpha_8^6 + \alpha_8^5 + \alpha_8^4 + \alpha_8^3 + 1 \\
\zeta_3 &= \alpha_8^5 + \alpha_8^2 + 1 \\
\zeta_4 &= \alpha_8^7 + \alpha_8^6 + \alpha_8^5 + \alpha_8^4 + \alpha_8^2 \\
\zeta_5 &= 1 \\
\zeta_6 &= \alpha_8^7 + \alpha_8^5 + \alpha_8^4 + \alpha_8^2 + 1 \\
\zeta_7 &= \alpha_8^7 + \alpha_8^3 + \alpha_8^2 + \alpha_8 + 1 \\
\zeta_8 &= \alpha_8^6 + \alpha_8^5 + \alpha_8 + 1
\end{aligned}
\]

The affine component of the S-box on an input \( x \in \mathbb{F}_{2^8} \), embedded in \( \mathbb{F}_{2^\lambda} \), can then be computed as \( \sum_{i=0}^{7} \zeta_i x^{2^i} + \zeta_8 \).

## B Deriving the CRT Multiplication Tables

The algorithms in Section 6 rely on precomputed tables \( \mathbf{F}, \mathbf{G}, \mathbf{W}_{\mathrm{tree}}, \mathbf{W}_{\mathrm{gate}}, \mathbf{W}_{\mathrm{crt}} \) and the moduli \( M_0, \ldots, M_{s-1} \in \mathbb{F}_2[X] \) (all fixed for each parameter set) to perform efficient bilinear multiplication in \( \mathbb{F}_{2^\lambda} \). We now explain how these tables are derived, for two purposes:

1. To allow regenerating or auditing the tables from scratch using only the parameters \( (\lambda, \tau, w_{\mathsf{grind}}) \).
2. As an alternative to using the tables, it’s possible to implement the multiplication directly from the moduli. This reduces storage costs and may allow additional optimizations.

In the submission package, we include a reference generator, `vole_mult_tables.py`, which follows these steps to produce the tables. To *verify correctness* of a set of tables, the machinery of this section is not needed. Instead, it suffices to run the self-contained check of Appendix B.6.

### B.1 Conventions

As in the ToPoly/ToBits correspondence of Figure 3.4, we identify a polynomial in \( \mathbb{F}_2[x]_{<n} \) with its coefficient vector in \( \mathbb{F}_2^n \), bit \( i \) being the coefficient of \( x^i \). This is how all moduli and matrix rows are stored in the tables (as hexadecimal integers). An \( \mathbb{F}_2 \)-linear form on \( \mathbb{F}_2^n \) is likewise a vector \( r \in \mathbb{F}_2^n \), applied as the inner product \( \langle r, v \rangle \). We write \( n_{\varDelta} := \lambda - w_{\mathsf{grind}} \) for the number of non-zero challenge bits, \( N := \lambda + n_{\varDelta} - 1 = 2\lambda - w_{\mathsf{grind}} - 1 \) for the number of coefficients of the polynomial product \( \hat{u}\hat{\varDelta} \), where \( \deg(\hat{u}) < \lambda \) and \( \deg(\hat{\varDelta}) < n_{\varDelta} \), and we write \( P_\lambda(x) \) for the FAEST field polynomial.

We want to build a *bilinear algorithm* for the map \( (\bar{\mathbf{u}}, \varDelta') \mapsto \bar{\mathbf{u}} \cdot \varDelta \): a triple \( (\mathbf{F}, \mathbf{G}, W) \) such that

\[
\mathsf{ToBits}(\bar{\mathbf{u}} \cdot \varDelta; \lambda) = W \cdot \big( (\mathbf{F} \cdot \mathsf{ToBits}(\bar{\mathbf{u}}; \lambda)) * (\mathbf{G} \cdot \varDelta') \big),
\]

where \( * \) is component-wise AND. Recall, \( \varDelta \) is the CRT lift of \( \varDelta' \in \{0, 1\}^{n_{\varDelta}} \) with respect to the moduli \( \{M_i\}_i \).

Each pair of rows \( (\mathbf{F}[e], \mathbf{G}[e]) \) defines one AND gate; the number of such gates is the only quantity that costs signature bytes, since every gate needs one correction bit per

<!-- PDF page 146 -->

mask, while the \( \mathbb{F}_2 \)-linear maps \( \mathbf{F}, \mathbf{G}, W \) are applied for free. The construction below splits \( W \) into \( \mathbf{W}_{\mathrm{tree}} \) and \( \mathbf{W}_{\mathrm{gate}} \): the first \( \tau \) places are served by the GGM trees at zero gate cost, so their contribution is separated out.

### B.2 Places, residues, and the degree budget

A *place* is either a power \( q(x)^e \) of a monic irreducible \( q \in \mathbb{F}_2[x] \), or the place at infinity taken with some multiplicity \( m_\infty \). Each place has a degree and an \( \mathbb{F}_2 \)-linear residue map, which reduces a degree \( < N \) polynomial \( f \).

- *Finite place* \( q^e \), degree \( e \deg q \): the residue is \( f \bmod q^e \). Its matrix over the \( N \) input coefficients is obtained by iterating \( x^{j+1} = x \cdot x^j \bmod q^e \) for \( j \in [0..N) \) and recording, for each \( j \), which residue coordinates the input coefficient \( f_j \) feeds.
- *Place at infinity with multiplicity* \( m_\infty \), degree \( m_\infty \): the residue is the top \( m_\infty \) coefficients \( (f_{N-1}, \ldots, f_{N-m_\infty}) \).

The places used must be distinct and their degrees must sum to \( N \), as in Section 6; the recovery of \( f \) from its residues is then the bijection proved there. After fixing the \( \tau \) tree places from the GGM tree, which contribute \( \sum_i d_i = n_{\varDelta} \), the *degree deficit* that the gates must cover is

\[
D \;=\; N - n_{\varDelta} \;=\; (2\lambda - w_{\mathsf{grind}} - 1) - (\lambda - w_{\mathsf{grind}}) \;=\; \lambda - 1,
\]

independent of \( w_{\mathsf{grind}} \). This is why \( n_{\mathsf{mult}} \) only mildy varies between parameter sets of the same \( \lambda \): the only difference is the available places left after fixing the \( \tau \) tree places.

### B.3 Cost of a place, and the choice of places

Let \( \mu(n) \) be the number of bit multiplications used to multiply two \( n \)-coefficient polynomials over \( \mathbb{F}_2 \) without reduction (giving \( 2n - 1 \) coefficients). Let \( \mu^{\mathsf{sh}}(n) \) be the count for the same product reduced modulo \( x^n \). For small values of \( n \), we compute each of these using dynamic programming over the constructions below. These are constructive upper bounds on bilinear complexity, and not all optimal: for instance, at \( n = 6 \), Montgomery also gives a 17-multiplication formula we did not implement, as it did not seem to improve any FAEST parameter set.

**Base.** \( \mu(1) = 1 \).

**Block split.** Viewing an \( n \)-coefficient polynomial as an \( s \)-coefficient polynomial in \( y = x^b \) with \( b = \lceil n/s \rceil \)-coefficient blocks gives \( \mu(n) \le \mu(s) \cdot \mu(b) \), for any \( 2 \le s < n \). This is Karatsuba/Toom applied recursively.

**Montgomery’s five-term formula [Mon05].** \( \mu(5) \le 13 \), using as the linear forms on both sides the 13 index sets over the five input coefficients

\[
01234,\ 0234,\ 0124,\ 0134,\ 023,\ 124,\ 34,\ 01,\ 04,\ 4,\ 3,\ 1,\ 0
\]

(each denoting the sum of the listed coefficients). This formula is optimal [BDEZ12].

**CRT over small places.** The full product of two \( n \)-coefficient inputs may itself be recursively computed by CRT decomposition using sub-places, with target degree \( 2n{-}1 \).

**\( \mathbb{F}_4 \) tower.** This construction does not give a full product algorithm, but we use it directly for places of even degrees in \( \{6, 8\} \). For an irreducible \( q \) of even degree \( d = 2m \), write \( \mathbb{F}_{2^d} = \mathbb{F}_4[x]/Q(x) \) with \( \deg Q = m \) and multiply over \( \mathbb{F}_4 \): a full product of \( m \)-term polynomials over \( \mathbb{F}_4 \) needs only \( 2m - 1 \) \( \mathbb{F}_4 \)-multiplications for \( m \le 3 \) (evaluation at \( 0, 1, \omega, \omega^2, \infty \)) and 8 for \( m = 4 \) (those five places plus one degree-2 place of the projective line). Each \( \mathbb{F}_4 \)-multiplication is 3 bit multiplications, and the remaining \( \mathbb{F}_4 \)-linear parts are all \( \mathbb{F}_2 \)-linear and hence free. The residue modulo \( q \) therefore costs 15 gates at degree 6 and 24 at degree 8. Note that this does *not* give \( \mu(6) = 15 \), since we only obtain the product modulo \( q \) and not the full unreduced result.

<!-- PDF page 147 -->

**Short products.** \( \mu^{\mathsf{sh}}(n) \le \mu(n) \) by truncation, and splitting \( A = A_0 + x^m A_1 \) with any \( m \ge \lceil n/2 \rceil \) kills the \( A_1 B_1 \) term modulo \( x^n \), giving \( \mu^{\mathsf{sh}}(n) \le \mu(m) + 2\mu^{\mathsf{sh}}(n - m) \); the generator minimises over \( m \).

The resulting values are

| \( n \) | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 | 11 | 12 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| \( \mu(n) \) | 1 | 3 | 6 | 9 | 13 | 18 | 22 | 26 | 30 | 35 | 39 | 44 |
| \( \mu^{\mathsf{sh}}(n) \) | 1 | 3 | 5 | 8 | 11 | 15 | 19 | 23 | 28 | 32 | 36 | 40 |

and the cost of a place is then

\[
\mathsf{cost}(q^e) = \begin{cases}
\mu^{\mathsf{sh}}(e) & q \in \{x,\, x + 1\}, \\
15 & \deg q = 6,\ e = 1, \\
24 & \deg q = 8,\ e = 1, \\
\mu(e \deg q) & \text{otherwise},
\end{cases}
\qquad
\mathsf{cost}(\infty^{m_\infty}) = \mu^{\mathsf{sh}}(m_\infty).
\]

The two linear places and the place at infinity are cheap because their residues are short products: for \( x^e \) the residue is the bottom \( e \) coefficients; for \( \infty^{m_\infty} \) the top \( m_\infty \), by the reversal identity of Section 6; and for \( (x + 1)^e \) the substitution \( y = x + 1 \) turns the residue into the bottom \( e \) coefficients in the shifted basis.

Choosing the extra places is then an exact multiple-choice knapsack: pick at most one multiplicity per place, so that the degrees sum to at least the deficit \( D \), minimising the total cost. Two properties of the places found are worth noting. Firstly, a power \( q^e \) is never preferable to \( e \) distinct irreducibles of the same degree, since already at \( d = 2 \), we have \( \mu(ed) > e\,\mu(d) \); higher multiplicities are therefore only ever taken when we run out of distinct places at the necessary degree, which happens for \( x \), \( x + 1 \), \( \infty \), and at \( x^2 + x + 1 \), the unique irreducible of degree 2, whose square appears in every portfolio. Secondly, the tree moduli must be excluded from the pool, which is why two parameter sets with the same \( \lambda \) can end up with different gate counts.

### B.4 The linear maps

We build the following three families of \( \mathbb{F}_2 \)-linear maps.

*Residue maps.* For a modulus \( q \) and an input width \( n \), the matrix of \( f \mapsto f \bmod q \) is obtained by the loop already described in Appendix B.2. These are used both to feed a place algorithm from the full-width inputs (widths \( \lambda \) and \( n_{\varDelta} \)) and to express a place’s residue as a function of the \( N \) product coefficients.

*The CRT lift* \( \mathbf{W}_{\mathrm{crt}} \). For each tree modulus \( M_i \), let \( Q_i := M_{\mathrm{tree}}/M_i \) and let \( E_i := Q_i \cdot (Q_i^{-1} \bmod M_i) \bmod M_{\mathrm{tree}} \) be the corresponding CRT idempotent, so that \( E_i \equiv 1 \pmod{M_i} \) and \( E_i \equiv 0 \pmod{M_j} \) for \( j \ne i \). The column of \( \mathbf{W}_{\mathrm{crt}} \) belonging to residue bit \( b \) of tree \( i \) is \( E_i \cdot x^b \bmod M_{\mathrm{tree}} \). By construction \( \mathbf{W}_{\mathrm{crt}} \cdot \varDelta' \) is the unique representative of degree less than \( n_{\varDelta} \) with the prescribed residues, which is the definition of \( \varDelta \) used in Section 6.

*Interpolation.* Stack the residue maps of all places — tree places first, then the extra places in a fixed order — as rows over the \( N \) product coefficients. This stack has rank \( N \), so admits a left inverse \( X \) computed by Gaussian elimination, where row \( c \) of \( X \) expresses coefficient \( c \) of the product as an XOR of residue coordinates. Composing \( X \) with the reduction map modulo \( P_\lambda(x) \) finishes the job.

<!-- PDF page 148 -->

### B.5 Assembling \( \mathbf{F} \), \( \mathbf{G} \), \( \mathbf{W}_{\mathrm{tree}} \) and \( \mathbf{W}_{\mathrm{gate}} \)

Given \( \lambda \), \( w_{\mathsf{grind}} \), the field polynomial \( p := P_\lambda \), the tree moduli \( M_0, \ldots, M_{\tau-1} \) and the chosen extra places \( \mathcal{P} = (P_0, \ldots, P_{s-\tau-1}) \) (in portfolio order, see Remark B.1), the tables are built as follows. Write \( n_{\mathsf{tree}} := \sum_i \deg M_i = n_{\varDelta} \).

1. *Evaluation rows.* Initialise the list \( \mathsf{ev} \) with the residue rows of \( M_0, \ldots, M_{\tau-1} \) over \( N \) columns, in tree order. These are the first \( n_{\mathsf{tree}} \) residue coordinates and cost no gates.
2. *Place algorithms.* For each extra place \( P \in \mathcal{P} \) in order, build its bilinear algorithm on inputs of widths \( (\lambda, n_{\varDelta}) \): take the underlying full or short product algorithm of Appendix B.3 and pre-compose its left and right linear forms with the residue maps of \( P \) at those two widths. Append its gates to the global gate list, record its output rows as masks over the global gate indices, and append its residue rows over \( N \) columns to \( \mathsf{ev} \).
3. *Interpolate and reduce.* Compute the left inverse \( X \) of \( \mathsf{ev} \) and the reduction rows \( R \) of \( f \mapsto f \bmod p \) over \( N \) columns. For each output coordinate \( r \in [0..\lambda) \), form the residue selector \( \sigma_r := \bigoplus_{c \in R[r]} X[c] \) and split it:

    \[
    \begin{aligned}
    \mathbf{W}_{\mathrm{tree}}[r] &:= \sigma_r \cap [0..n_{\mathsf{tree}}), \\
    \mathbf{W}_{\mathrm{gate}}[r] &:= \bigoplus_{j \,\in\, \sigma_r,\ j \,\ge\, n_{\mathsf{tree}}} \big( \text{output mask of residue coordinate } j \big).
    \end{aligned}
    \]

    Thus \( \mathbf{W}_{\mathrm{tree}} \) merely *selects* tree residue bits, while \( \mathbf{W}_{\mathrm{gate}} \) expands the extra places’ residue coordinates into gate outputs.

4. *Left rows.* \( \mathbf{F}[e] \) is the left linear form of gate \( e \), already over the \( \lambda \) coefficients of the mask.
5. *Right rows.* The gates’ right forms live over the \( n_{\varDelta} \) coefficients of the *lifted* \( \varDelta \). Compose them with \( \mathbf{W}_{\mathrm{crt}} \) to obtain rows acting on the residue bits \( \varDelta' \) directly: \( \mathbf{G}[e][j] := \langle \text{right form of gate } e,\ \mathbf{W}_{\mathrm{crt}}[\cdot, j] \rangle \).
6. *Prune.* Discard gates whose left or right form is zero, merge gates with identical \( (\mathbf{F}[e], \mathbf{G}[e]) \) into their first occurrence, discard gates referenced by no row of \( \mathbf{W}_{\mathrm{gate}} \), and renumber the survivors keeping their relative order. For every FAEST parameter set this step removes nothing, so the gate order is exactly the concatenation over places in portfolio order.

### B.6 Verification

Both sides of (3) are bilinear in \( (\bar{\mathbf{u}}_m, \varDelta') \). To completely verify the equation, it therefore suffices to check it on the \( \lambda \cdot (\lambda - w_{\mathsf{grind}}) \) basis pairs \( (\bar{\mathbf{u}}_m, \varDelta') = (x^i, e_j) \) using standard \( \mathbb{F}_2[x] \) arithmetic. Concretely, for each pair, compute \( \varDelta := \mathsf{ToField}(\mathbf{W}_{\mathrm{crt}} \cdot e_j, \lambda) \), form \( x^i \cdot \varDelta \bmod P_\lambda(x) \) directly, and compare against \( \mathbf{W}_{\mathrm{tree}} \cdot \mathsf{res}_\tau(x^i, \varDelta) \oplus \mathbf{W}_{\mathrm{gate}} \cdot ((\mathbf{F} \cdot x^i) * (\mathbf{G} \cdot e_j)) \). Alongside this, one should also check (1) that \( \mathbf{W}_{\mathrm{crt}} \) really is the CRT lift of the tree moduli (column \( j \) reduces to \( x^b \) modulo its own \( M_i \) and to 0 modulo every other), and (2) that \( M_{\mathrm{tree}} = \prod_i M_i \). Our generator script performs these verification steps for every parameter set.

### B.7 Implementing the product without the tables

Instead of using the \( \mathbf{F} \) and \( \mathbf{G} \) matrices, an implementation can directly compute the two vectors of \( n_{\mathsf{mult}} \) bits to be ANDed together: the signer needs \( (f_e(\bar{\mathbf{u}}_m))_e \) and the verifier needs \( (g_e(\varDelta))_e = (\mathbf{G}[e] \cdot \varDelta')_e \). By following the recursive structure of the bilinear algorithm, they can be evaluated with \( O(\lambda \log \lambda) \) word operations instead of \( O(\lambda n_{\mathsf{mult}}) \) bit operations for the dense matrix product. Concretely, for each mask:

<!-- PDF page 149 -->

1. *Signer.* For each extra place \( P \) in portfolio order, reduce \( \hat{u}_m \) modulo \( P \), then run the left half of \( P \)’s bilinear algorithm on the residue, emitting one bit per gate in the algorithm’s own order. Concatenating over places gives \( (f_e(\bar{\mathbf{u}}_m))_e \).
2. *Verifier.* Lift \( \varDelta' \) to \( \varDelta = \mathbf{W}_{\mathrm{crt}} \cdot \varDelta' \) once — either using \( \mathbf{W}_{\mathrm{crt}} \) or directly from the formula — and run the same loop with the right halves to obtain \( (\gamma_e)_e \).
3. *Recombination.* Both parties feed their gate shares and their tree residue shares through \( \mathbf{W}_{\mathrm{tree}}, \mathbf{W}_{\mathrm{gate}} \). These matrices are smaller (\( \lambda \times n_{\varDelta} \) and \( \lambda \times n_{\mathsf{mult}} \)) and may be worth precomputing, but we can alternatively run the interpolation of Appendix B.4 on the shares directly.

*Remark B.1 (Ordering in the portfolio).* One aspect that cannot change is the ordering of the AND gates. We fix this by: places in portfolio order (the place at infinity, then \( x^e \), then \( (x{+}1)^e \), then irreducibles by increasing degree and, within a degree, lexicographically by their coefficient vector, skipping those used as tree moduli); within a place, the gate order of the recursive construction; and then the pruning rule of Appendix B.5, which for every FAEST parameter set is the identity. An implementation that derives \( \mathbf{F} \) and \( \mathbf{G} \) on the fly must reproduce this order exactly, but this can be easily verified by comparing its output against the tables offline.

### B.8 Parameter set data

Table B.1 lists, for each parameter set, the data that fixes the construction. The tree degrees are \( d_i = k \) for \( i < \tau_1 \) and \( k - 1 \) otherwise, with \( k = \lfloor (\lambda - w_{\mathsf{grind}})/\tau \rfloor + 1 \) and \( \tau_1 = (\lambda - w_{\mathsf{grind}}) \bmod \tau \); the tree moduli are the lexicographically smallest distinct irreducibles of those degrees. Note that the eight sets fall into only four cost profiles: 312 gates at \( \lambda = 128 \), 504 at \( \lambda = 192 \), and 696 or 704 at \( \lambda = 256 \). FAEST-EM shares its tables with the corresponding FAEST variant except at \( \lambda = 192 \), where both EM variants have their own parameters.

| set | \( \lambda \) | \( \tau \) | \( w_{\mathsf{grind}} \) | tree degrees | \( n_{\varDelta} \) | \( m_\infty \) | #places | \( n_{\mathsf{mult}} \) | \( \bar{n}_{\mathsf{mult}}/8 \) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 128s | 128 | 11 | 7 | \( 11 \times 11 \) | 121 | 3 | 25 | 312 | 39 |
| 128f | 128 | 17 | 8 | \( 1 \times 8 + 16 \times 7 \) | 120 | 3 | 25 | 312 | 39 |
| 192s | 192 | 16 | 12 | \( 4 \times 12 + 12 \times 11 \) | 180 | 3 | 33 | 504 | 63 |
| 192f | 192 | 24 | 8 | \( 16 \times 8 + 8 \times 7 \) | 184 | 3 | 33 | 504 | 63 |
| 192s\_em | 192 | 16 | 8 | \( 8 \times 12 + 8 \times 11 \) | 184 | 3 | 33 | 504 | 63 |
| 192f\_em | 192 | 25 | 8 | \( 9 \times 8 + 16 \times 7 \) | 184 | 3 | 33 | 504 | 63 |
| 256s | 256 | 22 | 6 | \( 8 \times 12 + 14 \times 11 \) | 250 | 3 | 41 | 696 | 87 |
| 256f | 256 | 33 | 8 | \( 17 \times 8 + 16 \times 7 \) | 248 | 3 | 41 | 704 | 88 |

**Table B.1:** Places and gate counts per parameter set. “#places” counts the extra places only, excluding the \( \tau \) tree places; the last column is the per-mask correction row of \( \mathbf{c}_{\mathsf{mult}} \) in bytes.

For concreteness, the portfolio at \( \lambda = 128 \) consists of the place at infinity \( \infty^3 \) at 5 gates, the linear places \( x^5 \) and \( (x + 1)^5 \) at 11 gates each, the squared place \( (x^2 + x + 1)^2 \) at 9 gates, and 21 irreducibles used once: \( 2, 3, 6, 9 \) of degrees \( 3, 4, 5, 6 \) and one of degree 8, costing

\[
5 \;+\; 2 \cdot 11 \;+\; 9 \;+\; 2 \cdot 6 \;+\; 3 \cdot 9 \;+\; 6 \cdot 13 \;+\; 9 \cdot 15 \;+\; 24 \;=\; 312
\]

gates in total.
