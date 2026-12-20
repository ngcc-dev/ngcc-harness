<!-- PDF page 1 -->

# NEV-AKE

Algorithm Specifications and Supporting Documentation (version 1.1)

Jiang Zhang<sup>1</sup>, Shuqin Fan<sup>1</sup>, Kang Yang<sup>1</sup>, Jiangxia Ge<sup>2</sup>, Di Yan<sup>1</sup>, Debiao He<sup>3</sup>, Yu Yu<sup>4,5</sup>, Runqing Xu<sup>3</sup>, Jing Pan<sup>6</sup>, Yuanmi Chen<sup>5</sup>, Weijia Wang<sup>7</sup>, Cong Peng<sup>3</sup>, Hui Guo<sup>1</sup>, Hui Zhu<sup>6</sup>, and Ruikang Liu<sup>7</sup>

<sup>1</sup> State Key Laboratory of Cryptology, Beijing, China \
<sup>2</sup> China Telecom Quantum Group Ltd., Hefei, China \
<sup>3</sup> Wuhan University, Wuhan, China \
<sup>4</sup> Shanghai Jiao Tong University, Shanghai, China \
<sup>5</sup> East China Normal University, Shanghai, China \
<sup>6</sup> Xidian University, Xi’an, China \
<sup>7</sup> Shandong University, Qingdao, China

June 26, 2026

<!-- PDF page 2 -->

## Table of Contents

1 Introduction ... 1 \
1.1 Feature Statements ... 1 \
1.2 Overview of the Generic AKE Construction ... 2 \
1.3 Overview of the NEV-AKE Instantiation ... 4 \
2 Preliminaries ... 5 \
2.1 Notation ... 5 \
2.2 Distributions ... 5 \
2.3 Defintion of Public-Key Encryption ... 6 \
2.4 Definition of Key Encapsulation Mechanism ... 7 \
2.5 Two-Round Authenticated Key Exchange ... 8 \
2.6 CK<sup>+</sup> Security Model for AKE ... 9 \
2.7 Hardness Assumptions ... 13 \
3 Generic AKE Protocol from OW-CPA KEM and PKE ... 15 \
4 Concrete AKE Instantiation from NTRU and RLWE ... 18 \
4.1 Randomized Plaintext Encoding and Decoding ... 18 \
4.2 Detailed Descriptions of NEV-PKE-OW and NEV-KEM-OW ... 20 \
5 Concrete Parameters ... 24 \
6 Implementation Details ... 25 \
6.1 Partial NTT Multiplication ... 25 \
6.2 Partial NTT Inversion ... 27 \
6.3 Symmetric Primitives ... 27 \
6.4 Encoding of \(R_q\) Elements ... 28 \
6.5 Sampling Algorithms ... 31 \
6.6 The NEV-PKE-OW and NEV-KEM-OW Schemes ... 32 \
7 Performance Evaluation ... 35 \
8 Provable Security ... 36 \
8.1 Security Proof of GC-AKE in the CK<sup>+</sup> model under the ROM ... 36 \
8.2 Security Proof of GC-AKE in the CK<sup>+</sup> model under the QROM ... 40 \
8.3 Security Proof of NEV-PKE-OW and NEV-KEM-OW ... 40 \
8.4 Security Proof of NEV-AKE in the CK<sup>+</sup> model ... 42 \
9 Known Attacks ... 44 \
9.1 Attacks against ALWE ... 44 \
Primal Attack. ... 44 \
Dual Attack. ... 46 \
Refined MATZOV Attack (MATZOV<sup>†</sup>). ... 48 \
9.2 Solving the \(\mathrm{DNTRU}_{n,q,\chi_f,\chi_g,v}\) problem ... 50 \
9.3 Solving the \(\mathrm{sspRLWE}_{n,q,\chi_r,B_\eta,\bar{v}}\) problem ... 50 \
9.4 Concrete Security Estimates Against Lattice Attacks ... 51 \
9.5 Attacks Exploiting Decryption Failures ... 51 \
9.6 Attacks against Symmetric Primitives ... 55 \
10 Side-Channel Vulnerabilities and Countermeasures ... 55 \
10.1 Security Analysis ... 56

<!-- PDF page 3 -->

Key Generation Phase. ... 56 \
Decapsulation Phase. ... 56 \
10.2 A Discussion on Masking Countermeasures ... 56 \
Polynomial Sampling. ... 57 \
Masked Pt2Noise Module. ... 58 \
Masked Noise2Pt Module. ... 58 \
Masked Polynomial Inversion Module. ... 59 \
Masked Zero-Testing. ... 59 \
A Appendix ... 64 \
A.1 Proof of Lemma 4 ... 64 \
A.2 Proof of Lemma 5 ... 69 \
A.3 Proof of Lemma 6 ... 80 \
A.4 Proof of Lemma 7 ... 90 \
A.5 Proof of Theorem 3 ... 99

<!-- PDF page 4 -->

## 1 Introduction

### 1.1 Feature Statements

This document first presents a generic construction of Authenticated Key Exchange (AKE), based on Public Key Encryption (PKE) and Key Encapsulation Mechanism (KEM), where both of them satisfy One-Wayness under Chosen-Plaintext Attacks (OW-CPA). Then, we show an AKE instantiation under the NTRU and RLWE assumptions, based on the NEV-KEM scheme, which is an extension and improvement of the known scheme [71].

To instantiate the AKE generic construction, we design the OW-CPA PKE and KEM schemes in the NEV family. The PKE scheme NEV-PKE-OW is first designed and proven OW-CPA secure under the NTRU and Subset-Sum Parity Ring Learning with Error (sspRLWE) assumptions, where sspRLWE is an intermediate assumption which is essentially as hard as the standard RLWE assumption under appropriate choices of parameters. Then, NEV-PKE-OW is slightly modified to obtain an OW-CPA secure KEM scheme NEV-KEM-OW under the same assumptions. Below, we summarize the advantages of the NEV-AKE protocol:

- **New generic construction with provable security in the QROM.** We propose a new generic construction of AKE (called GC-AKE), which is provably secure in both Random Oracle Model (ROM) and Quantum Random Oracle Model (QROM). Our generic construction allows one to use an OW-CPA secure PKE and an OW-CPA secure KEM as central building blocks. We adopt the well-known CK<sup>+</sup> model [45,29] to prove security of GC-AKE. Compared to the state-of-the-art generic AKE construction [38] built from standard PKE/KEM primitives, GC-AKE achieves slightly better computational efficiency.

- **Efficient instantiation.** We use the PKE and KEM optimized variants of the NEV scheme in [71], i.e., NEV-PKE-OW and NEV-KEM-OW, to instantiate the AKE generic construction GC-AKE. As a result, we obtain a practical AKE protocol NEV-AKE with only two rounds. For the NEV-PKE-OW or NEV-KEM-OW scheme, both public key and ciphertext only consist of a single ring element, which can be fully stored with 670 bytes for 128-bit classical security without using compressing techniques (risk of patent issues) or LWR-like assumptions.

- **No independence assumptions:** Unlike many existing schemes that rely on a problematic assumption in the analysis of decryption failures, both of NEV-PKE-OW and NEV-KEM-OW deliberately avoid an error-correcting mechanism whose analysis would depend on the independence of coefficient failures—an assumption rigorously disproven both theoretically and empirically [22]. Instead, NEV-PKE-OW and NEV-KEM-OW adopt a decryption failure analysis based on the numeric computation of a worst-case union bound, which provides a provably sound upper bound on the failure probability. Consequently, this approach enables more robust parameter selection and substantially enhances the scheme’s reliability in real-world deployments.

- **Conservative security estimates:** Our concrete security analysis adopts a conservative approach, relying primarily on the Core-SVP model introduced in [5]—a standard and widely referenced methodology for estimating the hardness of lattice problems. However, recognizing recent progress in hybrid attacks

<!-- PDF page 5 -->

on LWE, as discussed in [15], we also account for the MATZOV algorithm [50], which represents a significant improvement in attacks against certain LWE parameter regimes. By including this algorithm in our estimates, we guarantee that our security claims remain valid under the latest cryptanalytic understanding, particularly for long-term security requirements.

- **Easy to implement securely:** NEV-AKE is designed to avoid complex and leakage-prone operations such as higher-order error-correcting codes, (discrete) Gaussian sampling, and floating-/fixed-point arithmetic. Instead, it unifies all parameter sets under the same modulus and fixed Number Theoretic Transform (NTT), ensuring a clean and side-channel-friendly arithmetic foundation.

- **Competitive performance:** The total communication cost of an initiator (resp., a responder) for 128-bit classical security is 1127 bytes (resp., 1127 bytes). Furthermore, the total computation time of an initiator (resp., a responder) for 128-bit classical security is about 0.048 ms (resp., 0.040 ms) for the reference implementation and 0.017 ms (resp., 0.016 ms) for the AVX optimization implementation.

- **Patent relevance:** A key design goal of NEV-AKE is to avoid techniques that carry significant patent risks. These include foundational methods that were prominent in the NIST PQC competition, such as the framework for GAM/LPR-like encryption and rounding-like or reconciliation mechanisms for ciphertext compression. It is worth noting that the underlying PKE and KEM schemes of NEV-AKE differ significantly from NTRU, and most of the relevant patents surrounding NTRU have now expired. In addition, we have filed two Chinese patent applications for NEV-AKE: CN202310188848.0, filed in early 2023, on the application of vector encoding/decoding to NTRU-like schemes; and CN201910340234.3, filed in early 2019, on the application of asymmetric RLWE. To ensure freedom to operate, we have submitted the necessary statements of free use as required.

### 1.2 Overview of the Generic AKE Construction

There exist several generic AKE constructions built upon KEMs [29,30,38,70,69], and they achieve provable security under different attack models. For the constructions in [29,30], the security is established in the CK<sup>+</sup> model [45], one of the strongest security models for AKE protocols. Specifically, the FSXY protocol [29] requires its underlying KEMs to satisfy IND-CPA and IND-CCA security, with its security proven in the standard model. To improve the efficiency, [30] further proposed a ROM-based FSXY and proved its security in the CK<sup>+</sup> model under the ROM. This proof also relaxes the security requirements of KEMs to OW-CPA and OW-CCA security, where the latter can be obtained by directly applying the Fujisaki-Okamoto (FO) transformation [31]. However, [30] does not provide a QROM security proof in the CK<sup>+</sup> model. Later, based on FSXY, [38] proposed a new AKE construction HKSU and gave a formal security proof in the QROM. Intuitively, [38] decomposed the FO transformation and embedded it directly inside HKSU, which renders HKSU very compact and eliminates several redundant hash evaluations. However, to achieve a tighter QROM security

<!-- PDF page 6 -->

bound, [38] requires the underlying PKE scheme to be IND-CPA secure, instead of the weaker OW-CPA secure. As for the AKE constructions proposed in [70,69], together with the subsequent works [58,59,48], broadly speaking, they are not designed upon standard OW/IND-CPA secure PKEs/KEMs. Instead, they either introduce particular cryptographic primitives (e.g., 2-Key KEMs, tagged KEMs) or adopt customized security notions (e.g., multi-user, multi-challenge, lossy), to achieve improved communication, stronger security, or tighter security proofs.

**\(\mathsf{Der}_{\mathsf{resp}}\) of HKSU:**

1: \(m_{j^*} \xleftarrow{\$} \mathcal{M}\) \
2: \(\widetilde{m} \xleftarrow{\$} \mathcal{M}\) \
3: \(r := \mathsf{G}(\widetilde{m})\) \
4: \(\widetilde{c} := \mathsf{PKE\text{-}IND.Enc}(\widetilde{pk}, \widetilde{m}; r)\) \
5: \(\cdots\cdots\)

**\(\mathsf{Der}_{\mathsf{resp}}\) of GC-AKE:**

1: \(m_{j^*} \xleftarrow{\$} \mathcal{M}\) \
2: \(\widetilde{m} \xleftarrow{\$} \mathcal{M}\) \
3: \(\cancel{r := \mathsf{G}(\widetilde{m})}\) \
4: \(\textcolor{blue}{(\widetilde{c}, K^*) := \mathsf{KEM\text{-}OW.Encap}(\widetilde{pk})}\) \
5: \(\cdots\cdots\)

**Fig. 1:** The responder’s key derivation algorithm \(\mathsf{DER}_{\mathsf{resp}}\) for HKSU and GC-AKE. Here \(\widetilde{pk}\) is the ephemeral public key generated by the initiator. In this figure, PKE-IND denotes an IND-CPA secure PKE scheme, and KEM-OW represents a OW-CPA secure KEM scheme.

In this document, we follow the paradigm of [29,30,38] to design a generic AKE construction based on the OW-CPA secure PKE and KEM, which are more practical. We do not involve any non-standard primitives or customized security notions. In particular, we propose a computation-efficient variant of HKSU, which we call GC-AKE. As shown in Fig. 1, compared with HKSU, GC-AKE uses a KEM scheme to generate the ciphertext \(\widetilde{c}\), and optimizes the key derivation algorithm \(\mathsf{Der}_{\mathsf{resp}}\) by removing the derandomization step \(r := \mathsf{G}(\widetilde{m})\), making the generation of \(\widetilde{c}\) more efficient. Essentially, similar to HKSU, GC-AKE decompose and embed the FO transformation into the AKE construction, but further removes one hash evaluation to achieve higher efficiency. It is worth noting that this removal is non-trivial: in the absence of derandomization, the domain-separation technique [43,38] used in the QROM proof of [38] is no longer valid, which requires us to develop a new QROM proof.

For the provable security of GC-AKE, we provide formal ROM and QROM security proofs for GC-AKE in the CK<sup>+</sup> model in Sec. 8. In contrast to the proof for HKSU given in [38], which requires IND-CPA security, our proof for GC-AKE only requires the underlying PKE and KEM schemes to satisfy weaker OW-CPA security. Moreover, unlike HKSU, our proof does not require the underlying PKE scheme to be \(\gamma\)-spread and does not introduce the extra Punc operation<sup>8</sup>.

<sup>8</sup> Roughly speaking, this operation removes one plaintext from the plaintext space, and the security proof for HKSU given in [38] relies on this operation to establish a specific property of *disjoint simulatability*. This in turn enables the application of domain-separation techniques in the QROM to prove the indistinguishability between the challenge key and a uniformly random key.

<!-- PDF page 7 -->

**Remark 1.** At a high level, the derandomization step \(r := \mathsf{G}(\widetilde{m})\) employed by HKSU allows it to have a concise QROM security proof with a relatively tight security bound. In our GC-AKE, by contrast, we have to use the One-Way to Hiding (O2H) lemma [67,6] to convert the adversary’s distinguishing advantage into the guessing advantage of the plaintext \(\widetilde{m}\). This yields a somewhat complex proof as well as a looser bound. Nevertheless, GC-AKE only requires OW-CPA security, and as mentioned earlier, GC-AKE also achieves a better generality and computational efficiency. Hence, we believe that the trade-off between practicality and tightness for GC-AKE is acceptable, and that GC-AKE is more friendly to AKE protocol designers. In fact, our instantiation of GC-AKE based on NEV validates this judgment. In particular, in Sec. 5, apart from the construction of parameter sets "C1/C2/C3" and "R1/R2/R3", we further build parameter set "C1<sup>∗</sup>/C2<sup>∗</sup>/C3<sup>∗</sup>" by introducing ciphertext compression into NEV-PKE-OW and NEV-KEM-OW. Since our security proof for GC-AKE only requires OW-CPA security and imposes no constraints on extra structures or additional properties, we are not required to check whether the compressed scheme satisfies certain specialized conditions. As a result, we can directly instantiate GC-AKE with parameter set "C1<sup>∗</sup>/C2<sup>∗</sup>/C3<sup>∗</sup>" to derive an AKE protocol with smaller communication size, achieving a communication reduction of at least 103 bytes.

### 1.3 Overview of the NEV-AKE Instantiation

Based on the new AKE generic construction, we obtain a concretely efficient AKE instantiation (called NEV-AKE) by instantiating the underlying PKE and KEM schemes with \(\mathsf{NEV}'\) at Asiacrypt 2023 [71], which is basically a variant of the NTRU encryption using a special polynomial plaintext modulus that allows vector decoding. Specifically, let \(n\) be a power of 2, and \(q\) be a prime. Let \(R = \mathbb{Z}[x]/(x^n+1)\) and \(R_q = \mathbb{Z}_q[x]/(x^n+1)\). Let \(v = (1 - x^{n/k}) \in R_q^*\) be a ring element, whose inverse is \(v^{-1} = \frac{q+1}{2}\bar{v} = \frac{q+1}{2}(1 + x^{n/k} + \cdots + x^{(k-1)n/k}) \in R_q^*\). Let \(\chi_f, \chi_g, \chi_r, \chi_e\) be four distributions over \(R\). The public key \(h\) and the ciphertext \(c\) of \(\mathsf{NEV}'\) have forms of

\[
h = vg/(vf' + 1) = g/(f' + v^{-1}), \qquad c = hr + e,
\]

where \(g \xleftarrow{\$} \chi_g, f' \xleftarrow{\$} \chi_f, r \xleftarrow{\$} \chi_r, e \xleftarrow{\$} \chi_e\). Note that by setting \(v = p\), the above construction is essentially the same as the original NTRU encryption. For decryption, we first compute \(u = (f'+v^{-1})c = gr+f'e+v^{-1}e\). Let \(\bar{v} = 1+x^{n/k}+\cdots+x^{(k-1)n/k}\), \(e_0 = \bar{v}e \bmod 2\), and \(2e_1 = \bar{v}e - e_0\), we have

\[
v^{-1} = \frac{q+1}{2}\bar{v}, \quad v^{-1}e = e_1 + \frac{q+1}{2}e_0 \in R_q, \text{ and } u = gr + f'e + e_1 + \frac{q+1}{2}e_0 \in R_q.
\]

Let \(\mathsf{Ext} : R_2 \to \{0,1\}^{n/k}\) be a function that returns the first \(n/k\) coefficients of \(e_0\). By the nice property of \(R_q = \mathbb{Z}_q[x]/(x^n+1)\) and the choice of \(\bar{v}\) (and \(v^{-1}\)), it is easy to check that \(e_0\) is essentially a polynomial with coefficients consisting of \(k\) copies of \(\mathsf{Ext}(e_0)\). This fact allows us to use a coefficient vector of \(u\) in \(k\) dimensions to decode each single coefficient of \(\mathsf{Ext}(e_0)\). Moreover, if \(\chi_e = B_\eta\) is a center binomial distribution with parameter \(\eta\), then there exists an efficient

<!-- PDF page 8 -->

randomized algorithm \(\mathsf{Pt2noise}(\cdot, \eta)\) such that (1) sampling an element \(e \xleftarrow{\$} B_\eta\) can be equivalently done by first sampling \(M \xleftarrow{\$} \{0,1\}^{n/k}\) and then outputting \(e = \mathsf{Pt2noise}(M, \eta)\); (2) for any \(e \xleftarrow{\$} \mathsf{Pt2noise}(M, \eta)\), we always have \(M = \mathsf{Ext}(\bar{v}e \bmod 2)\). This allows us to show that the above scheme is indeed an OW-CPA secure PKE scheme under the NTRU assumption and the sspRLWE assumption with binomial error distribution. For convenience, we rename the PKE scheme using \(\mathsf{Pt2noise}\) to encode the message as NEV-PKE-OW, which is exactly the PKE scheme \(\mathsf{NEV}'\) in [71]. The NEV-PKE-OW scheme can be easily extended to obtain the OW-CPA KEM scheme NEV-KEM-OW with slightly better computational performance by replacing \(e \xleftarrow{\$} \mathsf{Pt2noise}(M, \eta) \in R_q\) with \(e \xleftarrow{\$} B_\eta\).

## 2 Preliminaries

### 2.1 Notation

We use \(\kappa\) to denote the security parameter. For an algorithm \(\mathsf{A}\), we use \(y \leftarrow \mathsf{A}(x)\) to denote the procedure in which a polynomial-time algorithm \(\mathsf{A}\) is given an input \(x\) and then outputs \(y\). Let \(n\) be a power of 2, and \(q\) be a prime. We denote by \(R\) the ring \(R = \mathbb{Z}[X]/(X^n + 1)\) and by \(R_q\) the ring \(R_q = \mathbb{Z}_q[X]/(X^n + 1)\). The regular font letters (e.g., \(a, b\)) represent elements in \(R\) or \(R_q\) (including elements in \(\mathbb{Z}\) or \(\mathbb{Z}_q\)), and bold lower-case letters (e.g., \(\mathbf{a}, \mathbf{b}\)) denote vectors of \(R\) or \(\mathbb{Z}\) elements. We define an algorithm \(\mathsf{Ext}(a, k)\), which takes as input a ring element \(a = (a_0, \ldots, a_{n-1}) \in R\) and integer \(k \mid n\), and outputs \(K = (K_0, \ldots, K_{n/k-1}) \in \{0,1\}^{n/k}\), where \(K_i = \sum_{j=0}^{k-1} a_{jn/k+i} \bmod 2\). For a positive integer \(\ell \in \mathbb{Z}\), by \([\ell]\) we denote the set \(\{0, \ldots, \ell - 1\}\). By \(r' = r \bmod^{\pm} q\) we denote the unique element in the range \([-\frac{q-1}{2}, \frac{q-1}{2}]\) such that \(r' = r \bmod q\). For an element \(w \in \mathbb{Z}_q\), we write \(\lVert w \rVert_\infty\) to mean \(\lvert w \bmod^{\pm} q \rvert\). The \(\ell_\infty\) and \(\ell_2\) norms of a ring element \(w \in R_q\) is defined as that of its coefficient vector \(\mathbf{w} \in \mathbb{Z}_q^n\).

By \(x \xleftarrow{\$} \mathcal{D}\) we denote sampling \(x\) according to a distribution \(\mathcal{D}\) and by \(x \xleftarrow{\$} S\) we denote sampling \(x\) from a finite set \(S\) uniformly. When we write that sampling a polynomial \(g \xleftarrow{\$} \mathcal{D}\) from a distribution \(\mathcal{D}\) over \(\mathbb{Z}\), we mean that sampling each coefficient of \(g\) from \(\mathcal{D}\) individually. We use \(\log_b\) to denote the logarithm function in base \(b\) (e.g., 2 or natural constant \(e\)) and \(\log\) to represent \(\log_e\). We say that a function \(f : \mathbb{N} \to [0,1]\) is *negligible*, if for every positive \(c\) and all sufficiently large \(\kappa\) it holds that \(f(\kappa) < 1/\kappa^c\). We denote by \(\mathsf{negl} : \mathbb{N} \to [0,1]\) an (unspecified) negligible function.

### 2.2 Distributions

**Binomial Distribution.** The centered binomial distribution \(B_\eta\) with some positive \(\eta \in \mathbb{Z}\) is defined as follows:

\[
B_\eta = \left\{ \sum_{i=0}^{\eta-1} (a_i - b_i) : (a_0, \ldots, a_{\eta-1}, b_0, \ldots, b_{\eta-1}) \xleftarrow{\$} \{0,1\}^{2\eta} \right\}
\]

<!-- PDF page 9 -->

**Ternary Distribution.** The ternary distribution \(\mathcal{T}_\sigma\) with some positive real \(\sigma \in (0, 1/2)\) denotes the distribution of sampling a variable \(x \in \{-1, 0, 1\}\) with \(\Pr[x = 1] = \Pr[x = -1] = \sigma\), and \(\Pr[x = 0] = 1 - 2\sigma\). By this notation, we have \(\mathcal{T}_{1/3} = \mathcal{U}(\{-1, 0, 1\})\) is the uniform ternary distribution, and \(\mathcal{T}_{1/4} = B_1\) is the centered binomial distribution with \(\eta = 1\).

**Gaussian Distribution.** The Gaussian function \(\rho_{s,\mathbf{c}}(\mathbf{x})\) over \(\mathbb{R}^m\) centered at \(\mathbf{c} \in \mathbb{R}^m\) with parameter \(s > 0\) is defined as \(\rho_{s,\mathbf{c}}(\mathbf{x}) = \exp(-\pi\lVert\mathbf{x} - \mathbf{c}\rVert^2/s^2)\). For lattice \(\boldsymbol{\Lambda} \subseteq \mathbb{R}^m\), let \(\rho_{s,\mathbf{c}}(\boldsymbol{\Lambda}) = \sum_{\mathbf{x} \in \boldsymbol{\Lambda}} \rho_{s,\mathbf{c}}(\mathbf{x})\), and define the discrete Gaussian distribution over \(\boldsymbol{\Lambda}\) as \(D_{\boldsymbol{\Lambda},s,\mathbf{c}}(\mathbf{y}) = \frac{\rho_{s,\mathbf{c}}(\mathbf{y})}{\rho_{s,\mathbf{c}}(\boldsymbol{\Lambda})}\), where \(\mathbf{y} \in \boldsymbol{\Lambda}\). We omit the subscript \(\mathbf{c}\) in the above notations if \(\mathbf{c} = \mathbf{0}\).

**Lemma 1 ([10,46]).** For any real \(s, t > 0\), \(c \ge 1, C = c \cdot \exp(\frac{1-c^2}{2}) < 1\), integer \(m > 0\), and any \(\mathbf{y} \in \mathbb{R}^m\) we have that \(\Pr_{\mathbf{x} \xleftarrow{\$} D_{\mathbb{Z}^m,s}} [\lVert\mathbf{x}\rVert_\infty > t \cdot s] \le 2e^{-\pi t^2}\).

**Lemma 2 (Special case of [60, Theorem 3.1]).** Let \(\mathbf{V} \in \mathbb{Z}^{n \times n}\) be the multiplication matrix corresponding to the ring element \(v^{-1} = 1 - x^{n/k} \in R_q\). Let \(\alpha, \beta, \gamma > 0\) be reals such that \(\alpha \ge \omega(\sqrt{\log n})\), \(\gamma = \sqrt{\alpha^2 + 2\beta^2}\) and \(\alpha\beta/\gamma > \omega(\sqrt{\log n})\). Consider the following probabilistic experiment:

\[
\text{Choose } \mathbf{x}_2 \xleftarrow{\$} D_{\mathbb{Z}^n,\beta}, \text{ then choose } \mathbf{x}_1 \xleftarrow{\$} \mathbf{V}\mathbf{x}_2 + D_{\mathbb{Z}^n,\alpha}.
\]

Then, the marginal distribution of \(\mathbf{x}_1\) is statistically close to \(D_{\mathbb{Z}^n,\gamma}\).

### 2.3 Defintion of Public-Key Encryption

A Public-Key Encryption (PKE) scheme \(\Pi_{\mathrm{PKE}} = (\mathsf{KeyGen}, \mathsf{Enc}, \mathsf{Dec})\) with plaintext space \(\mathcal{M}\) consists of the following three polynomial-time algorithms:

- \(\mathsf{KeyGen}(1^\kappa)\): given a security parameter \(\kappa\) as input, output a pair of public and secret keys \((pk, sk)\), denoted as \((pk, sk) \leftarrow \mathsf{KeyGen}(1^\kappa)\).
- \(\mathsf{Enc}(pk, M; r)\): given the public key \(pk\), a plaintext \(M \in \mathcal{M}\) and a randomness \(r\) (which might be an empty string) as inputs, output a ciphertext \(C\), denoted as \(C \leftarrow \mathsf{Enc}(pk, M; r)\) or \(C \leftarrow \mathsf{Enc}(pk, M)\) in brief.
- \(\mathsf{Dec}(sk, C)\): given the secret key \(sk\) and a ciphertext \(C\) as inputs, output a plaintext \(M'\) (which might be \(\bot\)), denoted as \(M' \leftarrow \mathsf{Dec}(sk, C)\).

**Definition 1 (Encry-collision probability [38]).** For PKE scheme \(\Pi_{\mathrm{PKE}}\), we define the encry-collision probability as

\[
\gamma(\mathsf{Enc}) := \Pr \left[ \begin{array}{l} \mathsf{Enc}(pk, M; r) = \mathsf{Enc}(pk, M'; r') : (pk, sk) \leftarrow \mathsf{KeyGen}(1^\kappa), \\ M, M' \xleftarrow{\$} \mathcal{M}, r, r' \xleftarrow{\$} \mathcal{R} \end{array} \right] .
\]

On the notion of correctness, we recall the definition in [25], which focuses on worst-case correctness across all possible message choices. This definition is key to defending against attacks that exploit decryption failures.

<!-- PDF page 10 -->

**Definition 2 (\(\delta\)-correct [25]).** We say that a PKE scheme \(\Pi_{\mathrm{PKE}}\) with message space \(\mathcal{M}\) and randomness space \(\mathcal{R}\) is \(\delta\)-correct or has decryption failure rate \(\delta\) if

\[
\mathbb{E}\left[\max_{m \in \mathcal{M}} \Pr\left[\mathsf{Dec}(sk, c) \neq m : c = \mathsf{Enc}(pk, m; r), r \leftarrow_{\$} \mathcal{R}\right]\right] \le \delta.
\]

where the expectation is taken over \((pk, sk) \leftarrow \mathsf{KeyGen}(1^\kappa)\).

**Definition 3 (\(\gamma\)-spread [25]).** We say that a PKE scheme \(\Pi_{\mathrm{PKE}}\) with message space \(\mathcal{M}\), ciphertext space \(\mathcal{C}\), and randomness space \(\mathcal{R}\) is (weakly) \(\gamma\)-spread if

\[
\mathbb{E}\left[\max_{m \in \mathcal{M}, c \in \mathcal{C}} \Pr[c = \mathsf{Enc}(pk, m; r) : r \leftarrow_{\$} \mathcal{R}]\right] \le 2^{-\gamma},
\]

where the expectation is taken over \((pk, sk) \leftarrow \mathsf{KeyGen}(1^\kappa)\).

We recall the standard definition of One-Wayness under Chosen-Plaintext Attack (OW-CPA) for PKE schemes, which is modeled by an experiment between a challenger and an adversary \(\mathcal{A}\) shown in Fig. 2.

**OW-CPA Experiment \(\mathrm{Exp}^{\mathbf{ow\text{-}cpa}}_{\Pi_{\mathbf{PKE}},\mathcal{A}}(\kappa)\) for PKE:**

1: \((pk, sk) \leftarrow \Pi_{\mathrm{PKE}}.\mathsf{KeyGen}(1^\kappa)\); \
2: \(M^* \xleftarrow{\$} \mathcal{M}\); \
3: \(C^* \leftarrow \Pi_{\mathrm{PKE}}.\mathsf{Enc}(pk, M^*)\); \
4: \(M' \leftarrow \mathcal{A}(pk, C^*)\); \
5: If \(M' = M^*\), then **return** \(1\), else **return** \(0\).

**Fig. 2:** Experiment of OW-CPA security for PKE

**Definition 4 (OW-CPA PKE).** We say that a PKE scheme \(\Pi_{\mathrm{PKE}}\) is OW-CPA secure if for any PPT adversary \(\mathcal{A}\), its advantage

\[
\mathrm{Adv}^{\text{ow-cpa}}_{\Pi_{\mathrm{PKE}},\mathcal{A}}(\kappa) = \Pr\left[\mathrm{Exp}^{\text{ow-cpa}}_{\Pi_{\mathrm{PKE}},\mathcal{A}}(\kappa) = 1\right]
\]

is negligible in security parameter \(\kappa\), where \(\mathrm{Exp}^{\text{ow-cpa}}_{\Pi_{\mathrm{PKE}},\mathcal{A}}(\kappa)\) is depicted in Fig. 2.

### 2.4 Definition of Key Encapsulation Mechanism

A Key Encapsulation Mechanism (KEM) scheme \(\Pi_{\mathrm{KEM}} = (\mathsf{KeyGen}, \mathsf{Encap}, \mathsf{Decap})\) with session key space \(\mathcal{K}\) consists of the following three polynomial-time algorithms:

- \(\mathsf{KeyGen}(1^\kappa)\): given a security parameter \(\kappa\) as input, output a pair of public and secret keys \((pk, sk)\), denoted as \((pk, sk) \leftarrow \mathsf{KeyGen}(1^\kappa)\).
- \(\mathsf{Encap}(pk; r)\): given the public key \(pk\), and a randomness \(r\) as inputs, output a ciphertext \(C\) and a session key \(K \in \mathcal{K}\), denoted as \((C, K) \leftarrow \mathsf{Encap}(pk; r)\), or \((C, K) \leftarrow \mathsf{Encap}(pk)\) in brief.

<!-- PDF page 11 -->

– \(\mathsf{Decap}(sk, C)\): given a secret key \(sk\) and a ciphertext \(C\) as inputs, output a key \(K'\) (which might be a failure symbol \(\perp\)), denoted as \(K' \leftarrow \mathsf{Decap}(sk, C)\).

**Definition 5 (Encap/key-collision probability [38,59]).** For KEM scheme \(\Pi_{\text{KEM}}\), we define the encap-collision probability as

\[
\gamma(\mathsf{Encap}) := \Pr\left[\begin{array}{l} C_1 = C_2 : (pk, sk) \leftarrow \mathsf{KeyGen}(1^{\kappa}), r_1, r_2 \xleftarrow{\$} \mathcal{R}, \\ (C_1, K_1) \leftarrow \mathsf{Encap}(pk; r_1), (C_2, K_2) \leftarrow \mathsf{Encap}(pk; r_2) \end{array}\right] .
\]

Here \(\mathcal{R}\) denotes the randomness space used by \(\mathsf{Encap}\). We also define the key-collision probability of \(\Pi_{\text{KEM}}\) as

\[
\gamma(\mathsf{KeyGen}) := \Pr[pk = pk' : (pk, sk) \leftarrow \mathsf{KeyGen}(1^{\kappa}), (pk', sk') \leftarrow \mathsf{KeyGen}(1^{\kappa})].
\]

**Definition 6 (\(\delta\)-correct for KEM).** We say that a KEM scheme \(\Pi_{\text{KEM}}\) with randomness space \(\mathcal{R}\) is \(\delta\)-correct or has decryption failure rate \(\delta\) if

\[
\mathbb{E}\left[\Pr\left[\mathsf{Decap}(sk, C) \neq K : (C, K) = \mathsf{Encap}(pk, r), r \xleftarrow{\$} \mathcal{R}\right]\right] \le \delta .
\]

where the expectation is taken over \((pk, sk) \leftarrow \mathsf{KeyGen}(1^{\kappa})\).

Below, we recall the standard definition of OW-CPA security for KEM schemes, which is modeled by an experiment between a challenger and an adversary \(\mathcal{A}\) shown in Fig. 3.

**OW-CPA Experiment \(\mathrm{Exp}^{\mathbf{ow\text{-}cpa}}_{\Pi_{\mathbf{KEM}},\mathcal{A}}(\kappa)\) for KEM:**

1 \((pk, sk) \leftarrow \Pi_{\text{KEM}}.\mathsf{KeyGen}(1^{\kappa})\); \
2 \((C^*, K^*) \leftarrow \Pi_{\text{KEM}}.\mathsf{Encap}(pk)\); \
3 \(K' \leftarrow \mathcal{A}(pk, C^*)\); \
4 If \(K' = K^*\), then **return** \(1\), else **return** \(0\).

**Fig. 3:** Experiment of OW-CPA security for KEM

**Definition 7 (OW-CPA KEM).** We say that a KEM scheme \(\Pi_{\text{KEM}}\) is OW-CPA secure if for any PPT adversary \(\mathcal{A}\), its advantage

\[
\mathrm{Adv}^{\text{ow-cpa}}_{\Pi_{\text{KEM}},\mathcal{A}}(\kappa) = \Pr\left[\mathrm{Exp}^{\text{ow-cpa}}_{\Pi_{\text{KEM}},\mathcal{A}}(\kappa) = 1\right]
\]

is negligible in security parameter \(\kappa\), where \(\mathrm{Exp}^{\text{ow-cpa}}_{\Pi_{\text{KEM}},\mathcal{A}}(\kappa)\) is defined in Fig. 3.

### 2.5 Two-Round Authenticated Key Exchange

A two-round Authenticated Key Exchange (AKE) protocol \(\Pi_{\text{AKE}} = (\mathsf{AKE.KeyGen}, \mathsf{AKE.Init}, \mathsf{AKE.DER}_{\mathsf{resp}}, \mathsf{AKE.DER}_{\mathsf{init}})\) is executed in an interactive manner between an initiator \(\mathsf{P}_i\) and a responder \(\mathsf{P}_j\), and consists of the following four polynomial-time algorithms:

<!-- PDF page 12 -->

- \(\mathsf{AKE.KeyGen}(1^{\kappa})\): On input a security parameter \(\kappa\), the key-generation algorithm outputs a public-private key pair \((pk, sk)\), which is denoted by \((pk, sk) \leftarrow \mathsf{AKE.KeyGen}(1^{\kappa})\). In the key-generation phase, \(\mathsf{P}_i\) is able to run \((pk_i, sk_i) \leftarrow \mathsf{AKE.KeyGen}(1^{\kappa})\), and \(\mathsf{P}_j\) performs \((pk_j, sk_j) \leftarrow \mathsf{AKE.KeyGen}(1^{\kappa})\).
- \(\mathsf{AKE.Init}(sk_i, pk_j)\): On input a secret key \(sk_i\) and a public key \(pk_j\), the initialisation algorithm outputs a message \(M\) and a state \(st\), which is denoted by \((M, st) \leftarrow \mathsf{AKE.Init}(sk_i, pk_j)\).
- \(\mathsf{AKE.DER}_{\mathsf{resp}}(sk_j, pk_i, M)\): On input a secret key \(sk_j\), a public key \(pk_i\), and a message \(M\), the responder's derivation algorithm outputs a message \(M'\) and a session key \(K'\), which is denoted as \((M', K') \leftarrow \mathsf{AKE.DER}_{\mathsf{resp}}(sk_j, pk_i, M)\).
- \(\mathsf{AKE.DER}_{\mathsf{init}}(sk_i, st, M')\): On input a secret key \(sk_i\), the secret state \(st\) and message \(M'\), the initiator's derivation algorithm outputs a session key \(K\), which is denoted by \(K \leftarrow \mathsf{AKE.DER}_{\mathsf{init}}(sk_i, st, M')\).

To run a two-round AKE protocol, the \(\mathsf{AKE.Init}\), \(\mathsf{AKE.DER}_{\mathsf{resp}}\) and \(\mathsf{AKE.DER}_{\mathsf{init}}\) algorithms are executed interactively between two parties \(\mathsf{P}_i\) and \(\mathsf{P}_j\). Specifically, the two parties call the algorithms as follows:

1. The initiator \(\mathsf{P}_i\) runs \((M, st) \leftarrow \mathsf{AKE.Init}(sk_i, pk_j)\), and then sends \(M\) to \(\mathsf{P}_j\).
2. The responder \(\mathsf{P}_j\) runs \((M', K') \leftarrow \mathsf{AKE.DER}_{\mathsf{resp}}(sk_j, pk_i, M)\), and then sends \(M'\) to \(\mathsf{P}_i\).
3. \(\mathsf{P}_i\) computes \(K \leftarrow \mathsf{AKE.DER}_{\mathsf{init}}(sk_i, st, M')\).

**Definition 8 (Correctness).** We say that an AKE protocol \(\Pi_{\text{AKE}}\) run between two parties \(\mathsf{P}_i\) and \(\mathsf{P}_j\) is \(\delta\)-correct (or has correctness error \(\delta\)), if for all \(\kappa \in \mathbb{N}\), \((pk_i, sk_i), (pk_j, sk_j) \leftarrow \mathsf{AKE.KeyGen}(1^{\kappa})\), the following holds:

\[
\Pr\left[K \neq K' : (M, st) \leftarrow \mathsf{AKE.Init}(sk_i, pk_j), (M', K') \leftarrow \mathsf{AKE.DER}_{\mathsf{resp}}(sk_j, pk_i, M), K \leftarrow \mathsf{AKE.DER}_{\mathsf{init}}(sk_i, st, M')\right] \le \delta(\kappa).
\]

### 2.6 CK<sup>+</sup> Security Model for AKE

We adopt the CK<sup>+</sup> model [45,29] to prove the security of an AKE protocol. This model captures representative advanced attacks such as Key Compromise Impersonation (KCI), the attacks against weak Perfect Forward Secrecy (wPFS), and Maximal EXposure attacks (MEX).

We consider \(N\) parties \(\mathsf{P}_1, \ldots, \mathsf{P}_N\), where each party \(\mathsf{P}_i\) holds a (long-term) public-secret key pair \((pk_i, sk_i)\), and these parties will involve at most \(S\) sessions. The sessions run the protocol with access to the party's long-term key material, and also have their own local variables. The local variables of each session, indexed by the integer \(\mathsf{sID} \in \{1, \ldots, S\}\), are shown below.

- \(\mathsf{holder}[\mathsf{sID}]\): the party running the session \(\mathsf{sID}\).
- \(\mathsf{peer}[\mathsf{sID}]\): the party the session is communicating with.
- \(\mathsf{sent}[\mathsf{sID}]\): the message sent by the session \(\mathsf{sID}\).
- \(\mathsf{rece}[\mathsf{sID}]\): the message received by the session \(\mathsf{sID}\).
- \(\mathsf{role}[\mathsf{sID}] \in \{\mathsf{initiator}, \mathsf{responder}\}\): a string holds the information whether the session key was derived by \(\mathsf{AKE.DER}_{\mathsf{init}}\) or \(\mathsf{AKE.DER}_{\mathsf{resp}}\). We say \(\mathsf{sID}\) is an initiator (resp. responder) session if \(\mathsf{role}[\mathsf{sID}]\) is \(\mathsf{initiator}\) (resp. \(\mathsf{responder}\)).

<!-- PDF page 13 -->

– \(\mathsf{st}[\mathsf{sID}]\): a string holds (secret) internal state values and intermediary results required by the session. If \(\mathsf{role}[\mathsf{sID}]\)=\(\mathsf{initiator}\), then \(\mathsf{st}[\mathsf{sID}]\) is output by \(\mathsf{AKE.DER}_{\mathsf{init}}\), otherwise, \(\mathsf{st}[\mathsf{sID}] = \perp\).
– \(\mathsf{sKey}[\mathsf{sID}]\): the session key of \(\mathsf{sID}\).

**Definition 9 (Completed/Matching Sessions).** We say that a session \(\mathsf{sID}\) is completed if and only if \(\mathsf{sKey}[\mathsf{sID}] \neq \perp\). We say two sessions \(\mathsf{sID}\) and \(\mathsf{sID}'\) are matching if and only if the following requirements hold:

1. \((\mathsf{holder}[\mathsf{sID}], \mathsf{peer}[\mathsf{sID}]) = (\mathsf{peer}[\mathsf{sID}'], \mathsf{holder}[\mathsf{sID}'])\).
2. \((\mathsf{sent}[\mathsf{sID}], \mathsf{rece}[\mathsf{sID}]) = (\mathsf{rece}[\mathsf{sID}'], \mathsf{sent}[\mathsf{sID}'])\).
3. \(\mathsf{role}[\mathsf{sID}] \neq \mathsf{role}[\mathsf{sID}']\).

Let \(\mathfrak{M}(\mathsf{sID})\) denote the set of session identities which match \(\mathsf{sID}\).

**Definition 10 (Oracles in the CK<sup>+</sup> Model).** In the CK<sup>+</sup> model, the adversary \(\mathcal{A}\) is given black-box access to the oracles \(\mathsf{INIT}\), \(\mathsf{DER}_{\mathsf{init}}\), and \(\mathsf{DER}_{\mathsf{resp}}\), which runs the AKE algorithms \(\mathsf{AKE.Init}\), \(\mathsf{AKE.DER}_{\mathsf{init}}\), and \(\mathsf{AKE.DER}_{\mathsf{resp}}\), respectively. To model the adversary's control of the network, \(\mathcal{A}\) is allowed to establish new sessions via \(\mathsf{EST}\). Moreover, \(\mathcal{A}\) is given black-box access to the oracles \(\mathsf{REVEAL}\), \(\mathsf{REV\text{-}STATE}\), and \(\mathsf{CORRUPT}\) to reveal certain secret process data. The test (or challenge) oracle queried by \(\mathcal{A}\) is denoted as \(\mathsf{Test}\), which can be queried only once and returns the session key for \(\mathcal{A}\) to distinguish. In the following, for each oracle, we explain its corresponding function.

– \(\mathsf{EST}(i, j)\): The query means that \(\mathcal{A}\) wants to establish a new session \(\mathsf{sID}\) for holder \(i\) and its peer \(j\). Upon such a query, oracle \(\mathsf{EST}\) assigns a new session identity \(\mathsf{sID} := \mathsf{cnt}\) and sets \(\mathsf{holder}[\mathsf{sID}] := i\) and \(\mathsf{peer}[\mathsf{sID}] := j\) for \(\mathcal{A}\).
– \(\mathsf{INIT}(\mathsf{sID})\): The query means that \(\mathcal{A}\) asks the oracle to initiate session \(\mathsf{sID}\). Then the oracle generates the first round message \((M, st) \leftarrow \mathsf{AKE.Init}(sk_i, pk_j)\) and replies \(M\) to \(\mathcal{A}\). Here \(sk_i\) is the secret key of \(\mathsf{holder}[\mathsf{sID}]\) and \(pk_j\) is the public key of \(\mathsf{peer}[\mathsf{sID}]\).
– \(\mathsf{DER}_{\mathsf{resp}}(\mathsf{sID}, M)\): This query means that \(\mathcal{A}\) asks session \(\mathsf{sID}\) to respond the first-round message \(M\) (so \(\mathsf{role}[\mathsf{sID}]\) = \(\mathsf{responder}\)). The oracle invokes \((M', K_j) \leftarrow \mathsf{AKE.DER}_{\mathsf{resp}}(sk_j, pk_i, M)\) and return \(M'\) as the second round message to \(\mathcal{A}\).
– \(\mathsf{DER}_{\mathsf{init}}(\mathsf{sID}, M')\): This query means that \(\mathcal{A}\) asks \(\mathsf{sID}\) to respond the second-round message \(M'\) (so \(\mathsf{role}[\mathsf{sID}]\) = \(\mathsf{initiator}\)). The oracle invokes

  \[
  K_i \leftarrow \mathsf{AKE.DER}_{\mathsf{init}}(sk_i, pk_j, M', st[\mathsf{sID}])
  \]

  to generate the session key \(\mathsf{sKey}[\mathsf{sID}] := K_i\). Here \(sk_i\) is the secret key of \(\mathsf{holder}[\mathsf{sID}]\) and \(pk_j\) is the public key of \(\mathsf{peer}[\mathsf{sID}]\).
– \(\mathsf{REVEAL}(\mathsf{sID})\): It means that \(\mathcal{A}\) reveals the session key of session \(\mathsf{sID}\). The oracle will return \(\mathsf{sKey}[\mathsf{sID}]\) to \(\mathcal{A}\).
– \(\mathsf{REV\text{-}STATE}(\mathsf{sID})\): It means that \(\mathcal{A}\) reveals the internal state of session \(\mathsf{sID}\). The oracle will return \(\mathsf{st}[\mathsf{sID}]\) to \(\mathcal{A}\).
– \(\mathsf{CORRUPT}(i)\): It means that \(\mathcal{A}\) reveals the long-term key of party \(\mathsf{P}_i\). The oracle will return \(sk_i\) to \(\mathcal{A}\).

<!-- PDF page 14 -->

– \(\mathsf{TEST}(\mathsf{sID})\): It means that \(\mathcal{A}\) chooses \(\mathsf{sID}\) as the test session and the session key of \(\mathsf{sID}\) for challenge. The oracle will set \(K_0^* := \mathsf{sKey}[\mathsf{sID}]\), sample \(K_1^* \leftarrow \mathcal{K}\) and \(b \leftarrow \{0, 1\}\), and return \(K_b^*\) to \(\mathcal{A}\). Note that \(\mathcal{A}\) can query \(\mathsf{TEST}\) only once.

By querying \(\mathsf{CORRUPT}\), \(\mathcal{A}\) can corrupt both the test session's holder and peer, which models the possibility of performing KCI attacks and breaking wPFS. In addition, by querying \(\mathsf{CORRUPT}\) and \(\mathsf{REV\text{-}STATE}\) with a session, \(\mathcal{A}\) can obtain its the internal state, the long-term keys of the holder, the long-term keys of the peer, which models the possibility of performing MEX attacks.

Next, we define a particular property of the sessions in the CK<sup>+</sup> model, which is called freshness. This property is used to rule out certain meaningless attacks launched by the adversary. That is, we only evaluate whether the adversary succeeds when the test session is fresh.

**Definition 11 (Freshness).** Let \(\mathsf{sID}\) be a completed session between users \(\mathsf{P}_i\) and \(\mathsf{P}_j\), then we say session \(\mathsf{sID}\) is fresh if none of the following conditions hold:

1. The \(\mathsf{sKey}[\mathsf{sID}]\) is revealed to \(\mathcal{A}\), or the \(\mathsf{sKey}[\mathsf{sID}']\) for a \(\mathsf{sID}' \in \mathfrak{M}(\mathsf{sID})\) is revealed to \(\mathcal{A}\).
2. The long-term secret key \(sk_i\) of \(\mathsf{holder}[\mathsf{sID}]\) and the internal state \(\mathsf{st}[\mathsf{sID}]\) are both revealed to \(\mathcal{A}\).
3. There exists a \(\mathsf{sID}' \in \mathfrak{M}(\mathsf{sID})\) such that both the long-term key \(sk_j\) of \(\mathsf{peer}[\mathsf{sID}] = \mathsf{holder}[\mathsf{sID}']\) and the internal state \(\mathsf{st}[\mathsf{sID}']\) of session \(\mathsf{sID}'\) are revealed to \(\mathcal{A}\).
4. \(\mathfrak{M}(\mathsf{sID}) = \varnothing\) and the long-term secret key \(sk_j\) of \(\mathsf{peer}[\mathsf{sID}]\) is revealed to \(\mathcal{A}\).
5. \(\mathfrak{M}(\mathsf{sID}) = \varnothing\) and the internal state \(\mathsf{st}[\mathsf{sID}]\) is revealed to \(\mathcal{A}\). In particular, if the internal state \(\mathsf{st}[\mathsf{sID}]\) contains an ephemeral secret key \(\tilde{sk}\), this condition is replaced by \(\mathfrak{M}(\mathsf{sID}) = \varnothing\) and the state \(\mathsf{st}[\mathsf{sID}]/\tilde{sk}\) is revealed to \(\mathcal{A}\).

The last condition has a branch depending on whether \(\mathsf{st}[\mathsf{sID}]\) contains an ephemeral secret key. This is because the CK<sup>+</sup> model allows a particular partial reveal for the test session. Specifically, if the internal state (of the test session) carries an ephemeral secret key, then revealing this key to \(\mathcal{A}\) will not trigger a meaningless attack, which corresponds to the Case 2.(b) of [29, Definition 2].

*Remark 2.* In fact, this kind of partial reveal seems to have little practical relevance and renders the model description somewhat cumbersome. For this reason, the reformulated CK<sup>+</sup> model given in [38] (i.e., their \(\mathsf{IND\text{-}StAA}\) security) directly removes this partial reveal. In this document, since the CK<sup>+</sup> model is widely adopted for the security proofs of AKE protocols, we choose to retain such partial reveal for the sake of consistency.

**Definition 12 (Key Indistinguishability of AKE in the CK<sup>+</sup> Model).** We say that an AKE protocol \(\Pi_{\text{AKE}}\) with negligible correctness error has the key indistinguishability in the CK<sup>+</sup> model, if for any probabilistic polynomial-time adversary \(\mathcal{A}\), its advantage

\[
\mathrm{Adv}^{\text{KI-CK}^+}_{\Pi_{\text{AKE}}}(\mathcal{A}) = \left\lvert \Pr\left[1 \leftarrow \mathsf{KeyIND}^{\mathcal{A},0}_{\Pi_{\text{AKE}}}\right] - \Pr\left[1 \leftarrow \mathsf{KeyIND}^{\mathcal{A},1}_{\Pi_{\text{AKE}}}\right]\right\rvert
\]

is negligible in the security parameter \(\kappa\). Here game \(\mathsf{KeyIND}^{\mathcal{A},b}_{\Pi_{\text{AKE}}}\) (\(b \in \{0, 1\}\)) with respect to the adversary \(\mathcal{A}\) is defined in Fig. 4.

<!-- PDF page 15 -->

**\(\mathsf{KeyIND}^{\mathcal{A},b}_{\Pi_{\text{AKE}}}\) \((b \in \{0, 1\})\)**

\(cnt := 0\) //session counter \
\(\mathsf{sID}^* := 0\) //test session's id \
**for** \(i \in \{1, \ldots, N\}\) \
&emsp;\((pk_i, sk_i) \leftarrow \mathsf{AKE.KGen}\) \
&emsp;\(crp[i] := \) **false**//corruption variables \
**end for** \
\(b' \leftarrow \mathcal{A}^{\mathcal{O}_{\text{AKE}}}(pk_1, \ldots, pk_N)\) \
**if** \(\mathsf{sID}^*\) is not fresh \
&emsp;**return** \(0\) \
**return** \(b'\)

**\(\mathsf{EST}((i, j) \in \{1, \ldots, N\} \times \{1, \ldots, N\})\)**

\(cnt := cnt + 1\), \(\mathsf{sID} := cnt\) \
\((i, j) := (\mathsf{holder}[\mathsf{sID}], \mathsf{peer}[\mathsf{sID}])\) \
\(stRev[\mathsf{sID}] := \) **false** //state reveal variables \
\(keyRev[\mathsf{sID}] := \) **false** //session key reveal variables \
**return** \(\mathsf{sID}\)

**\(\mathsf{REVEAL\text{-}STATE}(\mathsf{sID})\)**

**if** \(\mathsf{st}[\mathsf{sID}] = \perp\), **return** \(\perp\) \
\(stRev[\mathsf{sID}] := \) **true** \
**return** \(\mathsf{st}[\mathsf{sID}]\)

**\(\mathsf{DER}_{\mathsf{resp}}(\mathsf{sID}, M)\)**

**if** \(\mathsf{holder}[\mathsf{sID}] = \perp\), **return** \(\perp\) \
**if** \(\mathsf{sent}[\mathsf{sID}] \neq \perp\), **return** \(\perp\) //no re-use \
**if** \(\mathsf{role}[\mathsf{sID}] = \mathsf{initiator}\), **return** \(\perp\) \
\(\mathsf{role}[\mathsf{sID}] := \mathsf{responder}\) \
\((j, i) := (\mathsf{holder}[\mathsf{sID}], \mathsf{peer}[\mathsf{sID}])\) \
\((M', K') := \mathsf{AKE.Der}_{\mathsf{resp}}(sk_j, pk_i, M)\) \
\(\mathsf{sKey}[\mathsf{sID}] := K'\) \
\((\mathsf{rece}[\mathsf{sID}], \mathsf{sent}[\mathsf{sID}]) := (M, M')\) \
**return** \(M'\)

**\(\mathsf{DER}_{\mathsf{init}}(\mathsf{sID}, M)\)**

**if** \(\mathsf{holder}[\mathsf{sID}] = \perp \lor st[\mathsf{sID}] = \perp\), **return** \(\perp\) \
**if** \(\mathsf{sKey}[\mathsf{sID}] \neq \perp\) \
&emsp;**return** \(\perp\) //no re-use \
\(\mathsf{role}[\mathsf{sID}] := \mathsf{initiator}\) \
\((i, j) := (\mathsf{holder}[\mathsf{sID}], \mathsf{peer}[\mathsf{sID}])\) \
\(\mathsf{sKey}[\mathsf{sID}] := \mathsf{AKE.Der}_{\mathsf{init}}(sk_i, pk_j, M, st[\mathsf{sID}])\) \
\(\mathsf{rece}[\mathsf{sID}] := M\) \
**return** \(\varnothing\)

**\(\mathsf{REVEAL}(\mathsf{sID})\)**

**if** \(\mathsf{sKey}[\mathsf{sID}] = \perp\), **return** \(\perp\) \
\(keyRev[\mathsf{sID}] := \) **true** \
**return** \(\mathsf{sKey}[\mathsf{sID}]\)

**\(\mathsf{CORRUPT}(i \in \{1, \ldots, N\})\)**

\(crp[i] := \) **true** \
**return** \(sk_i\)

**\(\mathsf{INIT}(\mathsf{sID})\)**

**if** \(\mathsf{holder}[\mathsf{sID}] = \perp\) \
&emsp;**return** \(\perp\) //session not-established \
**if** \(\mathsf{sent}[\mathsf{sID}] \neq \perp\), **return** \(\perp\) //no re-use \
\(\mathsf{role}[\mathsf{sID}] := \mathsf{initiator}\) \
\((i, j) := (\mathsf{holder}[\mathsf{sID}], \mathsf{peer}[\mathsf{sID}])\) \
\((M, st) := \mathsf{AKE.Init}(sk_i, pk_j)\) \
\((\mathsf{sent}[\mathsf{sID}], \mathsf{st}[\mathsf{sID}]) := (M, st)\) \
**return** \(M\)

**\(\mathsf{TEST}(\mathsf{sID})\)** //only one query

\(\mathsf{sID}^* := \mathsf{sID}\) \
**if** \(\mathsf{sKey}[\mathsf{sID}^*] = \perp\), **return** \(\perp\) \
\(K_0^* := \mathsf{sKey}[\mathsf{sID}^*]\), \(K_1^* \leftarrow \mathcal{K}\) \
**return** \(K_b^*\)

**Fig. 4:** The security games \(\mathsf{KeyIND}^{\mathcal{A},b}_{\Pi_{\text{AKE}}}\) (\(b \in \{0, 1\}\)). The \(\mathcal{O}_{\text{AKE}}\) is a set of oracles defined as \(\{\mathsf{EST}, \mathsf{INIT}, \mathsf{DER}_{\mathsf{resp}}, \mathsf{DER}_{\mathsf{init}}, \mathsf{REVEAL}, \mathsf{REV\text{-}STATE}, \mathsf{CORRUPT}, \mathsf{TEST}\}\).

<!-- PDF page 16 -->

### 2.7 Hardness Assumptions

Let \(n\) be a power of 2, and \(q\) a prime. Let \(R_q = \mathbb{Z}_q[x]/(x^n + 1)\). Let \(R_q^*\) denote all invertible ring elements in \(R_q\). Let \(\chi_f, \chi_g, \chi_r, \chi_e\) be four probability distributions over \(R\). Let \(v \in R_q^*\) be a publicly known small ring element.

**The NTRU Assumption.** The computational NTRU problem \(\mathrm{NTRU}_{n,q,\chi_f,\chi_g,v}\) asks an algorithm, given \(h = g/f \in R_q\) as input, to output \(f'\), where \(f' \xleftarrow{\$} \chi_f, g \xleftarrow{\$} \chi_g\) and \(f = vf' + 1 \in R_q^*\). The decisional NTRU problem \(\mathrm{DNTRU}_{n,q,\chi_f,\chi_g,v}\) asks an algorithm to distinguish the following two distributions:

\[
\{h = g/f \mid f' \xleftarrow{\$} \chi_f, g \xleftarrow{\$} \chi_g, \text{ and } f = vf' + 1, g \in R_q^*\} \text{ and } \{u \mid u \xleftarrow{\$} R_q^*\}.
\]

The computational (resp., decisional) NTRU assumption says that it is hard for any PPT algorithms to solve \(\mathrm{NTRU}_{n,q,\chi_f,\chi_g,v}\) (resp., \(\mathrm{DNTRU}_{n,q,\chi_f,\chi_g,v}\)) with non-negligible advantage over a random guess.

*Remark 3.* The above definition generalizes the common NTRU assumption with \(v = p \in R_q^*\) for some integer \(p\) (e.g., \(p = 3\) in [36,37,65,17]) with a publicly known ring element \(v \in R_q^*\). We note that this generalization is mild up to the choices of the secret key distribution \(\chi_f\), because \(\mathrm{NTRU}_{n,q,\chi_f,\chi_g,v}\) is essentially equivalent to the standard NTRU problem \(\mathrm{NTRU}_{n,q,\chi_f',\chi_g,p}\) with \(\chi_f' = p^{-1}v\chi_f\) (or \(\chi_f = pv^{-1}\chi_f'\)). In fact, the polynomial \(v = x + 2\) was recommended by the authors of the original NTRU cryptosystem as early as 2000 [37], and was investigated in [9,53,39,32,35,65].

Since its introduction [36], the NTRU problem has been studied more than 25 years, and there is no significant algorithmic progress. The decisional NTRU (DNTRU) assumption over the cyclotomic ring \(R = \mathbb{Z}_q[x]/(x^n + 1)\), which is also known as the decisional small polynomial ratio (DSPR) assumption, has been extensively used and investigated in [65,47,23,27,13,61]. Notably, Stehlé and Steinfeld [65] showed that the DNTRU assumption indeed holds unconditionally if \(\chi_f, \chi_g\) are discrete Gaussian distributions of standard deviation \(\sigma = \omega(n\sqrt{q})\) (We note that their proof mainly focuses on the special case \(v = 3\), but it essentially applies to any invertible \(v \in R_q^*\)). For small secret distributions, a variant of the NTRU problem over \(R_q = \mathbb{Z}_q[x]/(x^n + 1)\) is also shown to be at least as hard as the worst-case approximate SVP problem on ideal lattices [61].

**The RLWE Assumption.** The computational RLWE problem \(\mathrm{RLWE}_{n,q,\chi_r,\chi_e}\) asks an algorithm, given a polynomial number of samples from the distribution \(\{(a, b = ar + e) \mid a \xleftarrow{\$} R_q, e \xleftarrow{\$} \chi_e\}\) as inputs, to output the secret \(r \in R_q\), where \(r \xleftarrow{\$} \chi_r\). The decisional RLWE problem \(\mathrm{DRLWE}_{n,q,\chi_r,\chi_e}\) asks an algorithm, given a polynomial number of samples to distinguish the following two distributions:

\[
\{(a, b = ar + e) \mid a \xleftarrow{\$} R_q, e \xleftarrow{\$} \chi_e\} \text{ and } \{(a, u) \mid a \xleftarrow{\$} R_q, u \xleftarrow{\$} R_q\}.
\]

The computational (resp., decisional) RLWE assumption says that it is hard for any PPT algorithms to solve \(\mathrm{RLWE}_{n,q,\chi_r,\chi_e}\) (resp., \(\mathrm{DRLWE}_{n,q,\chi_r,\chi_e}\)) with non-negligible advantage over a random guess.

<!-- PDF page 17 -->

As an extension of the LWE problem [63], the RLWE problem was first considered in [66,49], and was provably as hard as some hard lattice problems such as the Shortest Vectors Problem (SVP) on ideal lattices.

**The Subset-Sum Parity RLWE Assumption.** We introduce a variant of the RLWE problem which we call subset-sum parity RLWE (sspRLWE) problem. Formally, the sspRLWE problem \(\mathrm{sspRLWE}_{n,q,\chi_r,\chi_e,v}\) asks an algorithm, given an RLWE instance \((a, b = ar + e) \in R_q\) as input, to output \(ve \bmod 2 \in R_2\) for some fixed ring element \(v \in R_2\). This name comes from the fact that for \(R = \mathbb{Z}[X]/(x^n+1)\), the \(i\)-th coefficient of \(ve \bmod 2 \in R_2\) is essentially equal to the parity of the subset sum \(\sum_{v_j=1} e_{(i-j) \bmod n}\) of the coefficient vector \(\mathbf{e} = (e_0, \ldots, e_{n-1})\) of \(e \in R_q\). The sspRLWE assumption says that it is hard for any PPT algorithms to solve \(\mathrm{sspRLWE}_{n,q,\chi_r,\chi_e,v}\) with non-negligible advantage over a random guess according to the distribution \(\chi' = v\chi_e \bmod 2\).

*Remark 4.* Our sspRLWE problem can be seen as a generalization of the RLWE problem [25] from a special choice of \(v = 1\) to a general chosen \(v \in R_2\). On the first hand, the \(\mathrm{sspRLWE}_{n,q,\chi_r,\chi_e,v}\) problem is not harder than the corresponding RLWE problem \(\mathrm{RLWE}_{n,q,\chi_r,\chi_e}\). On the other hand, if the DRLWE problem \(\mathrm{DRLWE}_{n,q,\chi_r,\chi_e}\) is hard, it seems that a RLWE sample \((a, b = ar + e)\) essentially hides all the information about \(e\), and that the best way for a PPT algorithm to solve the sspRLWE problem is to make a random guess on \(ve \bmod 2\) according to the distribution \(\chi' = v\chi_e \bmod 2\). Moreover, the problem of reducing \(\mathrm{DRLWE}_{n,q,\chi_r,\chi_e}\) to \(\mathrm{sspRLWE}_{n,q,\chi_r,\chi_e,v}\) can be seen as the problem of solving \(\mathrm{DRLWE}_{n,q,\chi_r,\chi_e}\) with modular hints \(ve \bmod 2\), and an efficient algorithm to solve \(\mathrm{sspRLWE}_{n,q,\chi_r,\chi_e,v}\) may directly lead to a more efficient algorithm to solve \(\mathrm{RLWE}_{n,q,\chi_r,\chi_e}\) according to the study in [20,51,14].

For our purpose, we are particularly interested in the problem \(\mathrm{sspRLWE}_{n,q,\chi_r,\chi_e,\bar{v}}\) satisfying the following two conditions:

– \(\bar{v} = 1 + x^{n/k} + x^{2n/k} + \cdots + x^{(k-1)n/k} \in R_2\) for some \(k \mid n\);
– \(\chi_e\) is the center binomial distribution.

Below, we show that for discrete Gaussian distributions, the \(\mathrm{sspRLWE}_{n,q,\chi_r,D_{\mathbb{Z}^n,\gamma},\bar{v}}\) problem is at least as hard as the decisional RLWE problem \(\mathrm{DRLWE}_{n,q,\chi_r,D_{\mathbb{Z}^n,\beta}}\) for sufficiently large parameters \(\gamma > \beta\), which can be extended to binomial distributions by a standard argument using Rényi divergence [8].

**Theorem 1.** Let \(n, q, k, \chi_r\) and \(\bar{v}\) be defined as above. Let \(\alpha, \beta, \gamma\) be three positive reals satisfying \(\alpha \ge \omega(\sqrt{\log n})\), \(\gamma = \sqrt{\alpha^2 + 2\beta^2}\), \(\alpha\beta/\gamma \ge \omega(\sqrt{\log n})\) and \(\gamma\sqrt{n} < q/2\). Let \(D_{\mathbb{Z}^n,\beta}, D_{\mathbb{Z}^n,\gamma}\) be two discrete Gaussian distributions with parameter \(\beta\) and \(\gamma\), respectively. If there is a PPT algorithm \(\mathcal{A}\) solving the \(\mathrm{sspRLWE}_{n,q,\chi_r,D_{\mathbb{Z}^n,\gamma},\bar{v}}\) problem (with probability negligibly close to 1), then there is another PPT algorithm \(\mathcal{B}\) solving the \(\mathrm{DRLWE}_{n,q,\chi_r,D_{\mathbb{Z}^n,\beta}}\) problem.

*Proof.* It is sufficient to give the description of \(\mathcal{B}\). Formally, let \(v^{-1} = 1 - x^{n/k}\), and it is easy to check that \(v^{-1}\bar{v} = 2 \in R_q = \mathbb{Z}_q[x]/(x^n + 1)\). Now, given a DRLWE tuple \((a, b) \in R_q \times R_q\) as input, \(\mathcal{B}\) first randomly chooses a polynomial \(e' \in R_q\)

<!-- PDF page 18 -->

from the distribution \(D_{\mathbb{Z}^n,\alpha}\), and sets \((a', b') = (v^{-1}a, v^{-1}b + e') \in R_q \times R_q\). Then, it runs algorithm \(\mathcal{A}\) with input \((a', b')\), and obtains \(w \in R_2\) from \(\mathcal{A}\). Finally, \(\mathcal{B}\) returns 1 if \(w = \bar{v}e' \bmod 2\), otherwise returns 0.

We now analyze the behavior of algorithm \(\mathcal{B}\). First, if \((a, b = ar + e)\) is a real \(\mathrm{DRLWE}_{n,q,\chi_r,D_{\mathbb{Z}^n,\beta}}\) tuple, then we have that the coefficients of \(e\) are chosen from \(D_{\mathbb{Z}^n,\beta}\). By Lemma 2, we have that the distribution of \(\hat{e} = v^{-1}e + e'\) is statistically close to \(D_{\mathbb{Z}^n,\gamma}\). Since \(\gamma\sqrt{n} < q/2\), we have that \(\lVert\hat{e}\rVert_\infty < q/2\) with probability negligibly close to 1 by Lemma 1, which means that \(\hat{e} \bmod q = \hat{e}\) holds with probability negligibly close to 1. Thus, the distribution of \((a' = v^{-1}a, b' = v^{-1}ar + \hat{e}) \in R_q \times R_q\) is statistically close to an \(\mathrm{sspRLWE}_{n,q,\chi_r,D_{\mathbb{Z}^n,\gamma},\bar{v}}\) tuple. Using the fact that \(v^{-1}\bar{v} = 2 \in R_q\) and \(w = \bar{v}\hat{e} = \bar{v}e' \bmod 2\), we have that \(\mathcal{B}\) will return 1 with probability negligibly close to 1. Second, if \((a, b)\) is randomly chosen from \(R_q \times R_q\), we have that \((a' = v^{-1}a, b' = v^{-1}b + e')\) is also randomly distributed over \(R_q \times R_q\). This means that the probability for any \(\mathcal{A}\) to output \(w \in R_2\) such that \(w = \bar{v}e' \bmod 2\) is negligible in \(n/k\) by our choice of \(e' \xleftarrow{\$} D_{\mathbb{Z}^n,\alpha}\) with \(\alpha \ge \omega(\sqrt{\log n})\). In all, we have shown that \(\mathcal{B}\) is a valid distinguisher for \(\mathrm{DRLWE}_{n,q,\chi_r,D_{\mathbb{Z}^n,\beta}}\) problem. This completes the proof. \(\square\)

*Remark 5.* The above proof is essentially obtained by replacing the pair \((a', b') = (2a, 2b+e')\) in the original proof of [71] with \((a', b') = (v^{-1}a, v^{-1}b+e')\). This change allows to obtain a slightly tighter proof. Concretely, by letting \(\beta = \alpha\) we have that \(\gamma = \sqrt{\alpha^2 + 2\beta^2}\) is about \(\sqrt{3}\) times larger than \(\beta\), which gives a strong theoretical connection between the hardness of sspRLWE and DRLWE. In fact, as discussed in [26] for the concrete hardness of the RLWE2 problem, we also believe that based on the state of the art of how RLWE problems are solved, the constant factor \(\sqrt{3}\) is an artificial outcome of the proof, and the \(\mathrm{sspRLWE}_{n,q,\chi_r,D_{\mathbb{Z}^n,\gamma},\bar{v}}\) problem with \(\gamma = \beta\) is already as hard as the \(\mathrm{DRLWE}_{n,q,\chi_r,D_{\mathbb{Z}^n,\beta}}\) problem. Intuitively, if the DRLWE problem \(\mathrm{DRLWE}_{n,q,\chi_r,\chi_e}\) is hard, then for any PPT sspRLWE solver \(\mathcal{A}\), the pair \((a, b = ar + e) \in R_q \times R_q\) is already indistinguishable from a uniformly random tuple over \(R_q \times R_q\), which indicates that \(\mathcal{A}\) should not have noticeable advantage over a trivial solver just making a random guess on \(ve \bmod 2\) according to the distribution \(\chi' = v\chi_e \bmod 2\).

## 3 Generic AKE Protocol from OW-CPA KEM and PKE

In this section, we present a generic construction for AKE as shown in Fig. 5, which is named as GC-AKE. This construction employs a OW-CPA secure KEM scheme KEM-OW, a OW-CPA secure PKE scheme PKE-OW, and hash functions

\[
\mathsf{H}_{\mathsf{init}} : \{0, 1\}^* \to \mathcal{K}, \mathsf{H}_{\mathsf{resp}} : \{0, 1\}^* \to \mathcal{K}, \mathsf{G} : \mathcal{M} \to \mathcal{R}, \mathsf{H} : \{0, 1\}^* \to \mathcal{K}
\]

as building blocks. Here \(\mathcal{M}\) (resp. \(\mathcal{R}\)) is the message (resp randomness) space of PKE-OW, and \(\mathcal{K}\) is the key space of GC-AKE. Note that the correctness of GC-AKE directly follows from the correctness of KEM-OW and PKE-OW. In Algorithms 1 to 4, we formally describe the four constituting algorithms of GC-AKE, that is, the GC-AKE.KeyGen, GC-AKE.Init, GC-AKE.Der\(_{\mathsf{resp}}\), and GC-AKE.Der\(_{\mathsf{init}}\).

<!-- PDF page 19 -->

**Fig. 5:** The generic AKE protocol GC-AKE between \(\mathsf{P}_i\) and \(\mathsf{P}_j\).

> **[Figure description]** Two-column protocol diagram. Left column header: Initiator \(\mathsf{P}_i\); right column header: Responder \(\mathsf{P}_j\). Above a dashed horizontal line (key generation, both parties):
>
> - Initiator: \((pk_i, sk_i) \leftarrow \mathsf{PKE\text{-}OW.KeyGen}(1^{\kappa})\); then \(s_i \xleftarrow{\$} \mathcal{M}, sk_i' := (sk_i, s_i)\)
> - Responder: \((pk_j, sk_j) \leftarrow \mathsf{PKE\text{-}OW.KeyGen}(1^{\kappa})\); then \(s_j \xleftarrow{\$} \mathcal{M}, sk_j' := (sk_j, s_j)\)
>
> Below the dashed line, in order:
>
> 1. Initiator: \(m_j \xleftarrow{\$} \mathcal{M}, c_j := \mathsf{PKE\text{-}OW.Enc}(pk_j, m_j; \mathsf{G}(m_j))\)
> 2. Initiator: \((\widetilde{pk}, \widetilde{sk}) \leftarrow \mathsf{KEM\text{-}OW.KeyGen}(1^{\kappa})\)
> 3. Initiator: \(M := (c_j, \widetilde{pk})\)
> 4. Message Initiator \(\mathsf{P}_i\) \(\rightarrow\) Responder \(\mathsf{P}_j\), arrow labelled \(M = (c_j, \widetilde{pk})\)
> 5. Initiator: \(st := (\widetilde{pk}, \widetilde{sk}, m_j, c_j)\)
> 6. Responder: \(m_i \xleftarrow{\$} \mathcal{M}\)
> 7. Responder: \(c_i := \mathsf{PKE\text{-}OW.Enc}(pk_i, m_i; \mathsf{G}(m_i))\)
> 8. Responder: \((\widetilde{K}, \widetilde{c}) \leftarrow \mathsf{KEM\text{-}OW.Encap}(\widetilde{pk})\)
> 9. Responder: \(m_j' := \mathsf{PKE\text{-}OW.Dec}(sk_j, c_j)\)
> 10. Responder: \(M' := (c_i, \widetilde{c})\)
> 11. Responder: **if** \(m_j' = \perp \lor c_j \neq \mathsf{PKE\text{-}OW.Enc}(pk_j, m_j'; \mathsf{G}(m_j'))\)
> 12. Responder (indented): \(K_{i,j} := \mathsf{H}_{\mathsf{resp}}(s_j, m_i, c_j, \widetilde{K}, i, j, M, M')\)
> 13. Responder: \(K_{i,j} := \mathsf{H}(m_i, m_j', \widetilde{K}, i, j, M, M')\); at the same height, message Responder \(\mathsf{P}_j\) \(\rightarrow\) Initiator \(\mathsf{P}_i\), arrow labelled \(M' = (c_i, \widetilde{c})\)
> 14. Initiator: \(m_i' := \mathsf{PKE\text{-}OW.Dec}(sk_i, c_i)\)
> 15. Initiator: \(\widetilde{K'} := \mathsf{KEM\text{-}OW.Decap}(\widetilde{sk}, \widetilde{c})\)
> 16. Initiator: **if** \(m_i' = \perp \lor c_i \neq \mathsf{PKE\text{-}OW.Enc}(pk_i, m_i'; \mathsf{G}(m_i'))\)
> 17. Initiator (indented): \(K_{i,j}' := \mathsf{H}_{\mathsf{init}}(s_i, c_i, m_j, \widetilde{K'}, i, j, M, M')\)
> 18. Initiator: \(K_{i,j}' := \mathsf{H}(m_i', m_j, \widetilde{K'}, i, j, M, M')\)

**Algorithm 1** \(\mathsf{GC\text{-}AKE.KeyGen}(1^{\kappa})\): key generation \
**Input:** Security parameter \(\kappa\) \
**Output:** Public key \(pk_i\) and secret key \(sk_i'\) \
1 \((pk_i, sk_i) = \mathsf{PKE\text{-}OW.KeyGen}(1^{\kappa})\); \
2 \(s_i \xleftarrow{\$} \mathcal{M}, sk_i' := (sk_i, s_i)\); \
3 **return** \((pk_i, sk_i')\).

**Algorithm 2** \(\mathsf{GC\text{-}AKE.Init}(sk_i', pk_j)\): initialization \
**Input:** \(sk_i' = (sk_i, s_i)\), \(pk_j\) \
**Output:** \((M, st)\) \
1 \(m_j \xleftarrow{\$} \mathcal{M}\); \
2 \(c_j := \mathsf{PKE\text{-}OW.Enc}(pk_j, m_j; \mathsf{G}(m_j))\); \
3 \((\widetilde{pk}, \widetilde{sk}) \leftarrow \mathsf{KEM\text{-}OW.KeyGen}(1^{\kappa})\); \
4 \(M := (c_j, \widetilde{pk})\); \
5 \(st := (\widetilde{pk}, \widetilde{sk}, m_j, c_j)\); \
6 **return** \((M, st)\).

<!-- PDF page 20 -->

**Algorithm 3** \(\mathsf{GC\text{-}AKE.Der}_{\mathsf{resp}}(sk_j', pk_i, M)\): \(\mathsf{P}_j\) derives a session key \
**Input:** \(sk_j' = (sk_j, s_j)\), \(pk_i\), \(M = (c_j, \widetilde{pk})\) \
**Output:** \((M', K_{i,j})\) \
1 \(m_i \xleftarrow{\$} \mathcal{M}\); \
2 \(c_i := \mathsf{PKE\text{-}OW.Enc}(pk_i, m_i; \mathsf{G}(m_i))\); \
3 \((\widetilde{K}, \widetilde{c}) \leftarrow \mathsf{KEM\text{-}OW.Encap}(\widetilde{pk})\); \
4 \(m_j' := \mathsf{PKE\text{-}OW.Dec}(sk_j, c_j)\); \
5 \(M' := (c_i, \widetilde{c})\); \
6 **if** \(m_j' = \perp \lor c_j \neq \mathsf{PKE\text{-}OW.Enc}(pk_j, m_j'; \mathsf{G}(m_j'))\); \
7 &emsp;\(K_{i,j} := \mathsf{H}_{\mathsf{resp}}(s_j, m_i, c_j, \widetilde{K}, i, j, M, M')\); \
8 \(K_{i,j} := \mathsf{H}(m_i, m_j', \widetilde{K}, i, j, M, M')\); \
9 **return** \((M', K_{i,j})\).

**Algorithm 4** \(\mathsf{GC\text{-}AKE.Der}_{\mathsf{init}}(sk_i', st, M')\): \(\mathsf{P}_i\) derives a session key \
**Input:** \(sk_i' = (sk_i, s_i)\), \(st = (\widetilde{pk}, \widetilde{sk}, m_j, c_j)\), \(M' = (c_i, \widetilde{c})\) \
**Output:** \(K_{i,j}'\) \
1 \(m_i' := \mathsf{PKE\text{-}OW.Dec}(sk_i, c_i)\); \
2 \(\widetilde{K'} := \mathsf{KEM\text{-}OW.Decap}(\widetilde{sk}, \widetilde{c})\); \
3 **if** \(m_i' = \perp \lor c_i \neq \mathsf{PKE\text{-}OW.Enc}(pk_i, m_i'; \mathsf{G}(m_i'))\); \
4 &emsp;\(K_{i,j}' := \mathsf{H}_{\mathsf{init}}(s_i, c_i, m_j, \widetilde{K'}, i, j, M, M')\); \
5 \(K_{i,j}' := \mathsf{H}(m_i', m_j, \widetilde{K'}, i, j, M, M')\); \
6 **return** \(K_{i,j}'\).

In fact, the OW-CPA KEM scheme used by GC-AKE can also be substituted with an OW-CPA PKE scheme. The rationale, for choosing an OW-CPA KEM scheme here, is that our subsequently proposed PKE scheme NEV-PKE-OW naturally induces an OW-CPA KEM scheme NEV-KEM-OW, and the encapsulation algorithm of NEV-KEM-OW is slightly more efficient than the encryption algorithm of NEV-PKE-OW. For this reason, we adopt the OW-CPA KEM scheme here to obtain an AKE protocol with better computational efficiency. Furthermore, since the decapsulation algorithm of NEV-KEM-OW never outputs the failure symbol \(\perp\), for simplicity, our GC-AKE (Fig. 5) omits the judgment on whether \(\widetilde{K'}\) equals \(\perp\), and only checks whether the decryption of \(c_i\) and \(c_j\) succeeds. We point out that by using an implicit-rejection strategy analogous to that of the HKSU construction [38], namely, introducing extra random oracles to output a pseudorandom session key whenever \(\widetilde{K'} = \perp\), the security proof of GC-AKE presented in Sec. 8 can be also generalized to the case where \(\widetilde{K'}\) may output \(\perp\).

In the security proof of GC-AKE presented in Sec. 8, the hash functions \(\mathsf{H}_{\mathsf{init}}\), \(\mathsf{H}_{\mathsf{resp}}\), \(\mathsf{G}\), and \(\mathsf{H}\) are modeled as random oracles. Hence, GC-AKE is actually a ROM-based generic AKE construction. As shown in Table 1, compared with several well-known ROM-based generic AKE constructions, our GC-AKE construction has certain advantages in terms of generality and computational efficiency.

– Unlike FSXY [30], which requires an OW-CCA secure KEM together with an OW-CPA secure KEM, GC-AKE only relies on OW-CPA secure PKE and KEM. Meanwhile, we provide the security proof in the QROM for GC-AKE. In terms of computational efficiency, each party in GC-AKE only needs three hash eval-

<!-- PDF page 21 -->

uations. In contrast, FSXY requires five hash evaluations when adopting the FO transformation to derive an OW-CCA secure KEM.

- Compared with HKSU [38], our GC-AKE eliminates the need for an IND-CPA secure PKE and merely uses an OW-CPA secure PKE and an OW-CPA secure KEM. Moreover, our GC-AKE does not require the underlying PKE to be \(\gamma\)-spread and does not introduce the extra Punc operation. As for the efficiency, the responder of GC-AKE is able to save one hash evaluation relative to HKSU.

Essentially, FSXY, HKSU, and GC-AKE follow the same design paradigm but differ in the use of the FO transformation: FSXY uses it directly, while HKSU and GC-AKE decompose it into modules of derandomization and re-encryption check and then integrate them into the AKE protocols. We point out that, compared with HKSU, our GC-AKE integrates these modules in a more practical manner, and we further provide a security proof merely based on the OW-CPA security. These two features endow GC-AKE with the aforementioned advantages.

**Table 1:** Comparison of well-known ROM-based AKE constructions. "Requirement" indicates the property needed to be satisfied by the underlying primitives. "Comm." indicates the construction’s communication. "\(x\) cip + \(y\) pk" stands for the communication cost consisting of \(x\) ciphertexts and \(y\) public keys. "Comp." represents the computational cost of either initiator or responder. "\(x\) en/de + \(y\) hash" stands for \(x\) encryption/decryption or encapsulation/decapsulation operations and \(y\) hash evaluations.

| Construction | ROM | QROM | Underlying primitives | Requirement | Comm. | Comp. (initiator) | Comp. (responder) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| FSXY [30] | ✓ | \ | OW-CCA KEM<sup>a</sup> <br> OW-CPA KEM | \ | 3 cip + 1 pk | 4 en/de + 5 hash | 4 en/de + 5 hash |
| HKSU [38] | ✓ | ✓ | IND-CPA PKE | \(\gamma\)-spread <br> Punc | 3 cip + 1 pk | 4 en/de + 3 hash | 4 en/de + 4 hash |
| GC-AKE | ✓ | ✓ | OW-CPA KEM <br> OW-CPA PKE | \ | 3 cip + 1 pk | 4 en/de + 3 hash | 4 en/de + 3 hash |

<sup>a</sup> Without loss of generality, we regard the OW-CCA secure KEM as that obtained by applying the FO transformation, which is exactly the approach adopted in [30].

## 4 Concrete AKE Instantiation from NTRU and RLWE

In this section, we first describe an OW-CPA secure PKE scheme NEV-PKE-OW from the decisional NTRU and sspRLWE assumptions, and then extend it to get an OW-CPA secure KEM scheme NEV-KEM-OW. By integrating NEV-PKE-OW and NEV-KEM-OW into the generic construction GC-AKE, we directly obtain a concretely efficient AKE instantiation NEV-AKE. We begin by describing our vector decoding technique.

### 4.1 Randomized Plaintext Encoding and Decoding

Let \(n\) be a power of 2, and \(q\) be a prime. Let \(R = \mathbb{Z}[x]/(x^n + 1)\) and \(R_q = \mathbb{Z}_q[x]/(x^n + 1)\). Let \(\mathcal{M} = \{0, 1\}^{n/k}\) be the plaintext space. Let \(v = (1 - x^{n/k}) \in R_q^*\)

<!-- PDF page 22 -->

be a ring element, whose inverse is \(v^{-1} = \frac{q+1}{2}(1 + x^{n/k} + \cdots + x^{(k-1)n/k}) \in R_q^*\). Let \(B_\eta\) be the binomial distribution with parameter \(\eta \in \mathbb{Z}\). We define a pair of encoding and decoding algorithm \((\mathsf{Pt2noise}, \mathsf{Noise2Pt})\) as follows:

- \(\mathsf{Pt2noise}(M, \eta)\) : given a plaintext \(M \in \{0, 1\}^{n/k}\) and an integer \(\eta\) as inputs, first randomly choose \(s \xleftarrow{\$} \{0, 1\}^{2n\eta - n/k}\), and parse \(s = (s_0, \ldots, s_{2k\eta-2})\) as \((2k\eta - 1)\) blocks of \(n/k\) bits (i.e., \(s_i \in \{0, 1\}^{n/k}\) for all \(i \in [2k\eta - 1]\)). Then, set \(s_{2k\eta-1} = M \oplus (\oplus_{i=0}^{2k\eta-2} s_i) \in \{0, 1\}^{n/k}\), arrange the bit string \((s_0, \ldots, s_{2k\eta-1}) \in \{0, 1\}^{2n\eta}\) as a bit array with \(2\eta\) rows and \(n\) columns, and use the \(2\eta\) bits in the \(i\)-th column as the randomness to sample the \(i\)-th coefficient of a polynomial \(m \in R_q\) from \(B_\eta\), as depicted in Fig. 6. Finally, return \(m = m_0 + m_1 x + \cdots + m_{n-1} x^{n-1} \in R_q\), where

  \[
  m_{in/k+j} = \sum_{t=0}^{\eta-1} (s_{2i\eta+t,j} - s_{2i\eta+\eta+t,j}) \text{ for } i \in [k], j \in [n/k].
  \]

**Fig. 6:** The bit array for randomized encoding of a plaintext

> **[Figure description]** Bit array with \(n\) columns, drawn as two stacked blocks of \(\eta\) rows each (each block has a left brace labelled \(\eta\) rows), and a bottom row labelled \(m\) under a brace labelled \(n\) columns. Seven column positions are drawn from left to right: column 1 (entries with second index \(0\)), then "\(\cdots\)", column 2 (second index \(n/k-1\)), a middle column (unshaded, second index \(0\)), "\(\cdots\)", column 3 (second index \(0\)), "\(\cdots\)", column 4 (second index \(n/k-1\)). Columns 1, 2, 3, 4 have light gray cells; the middle column has no shading. Each block cell is given as top row, vertical dots, bottom row.
>
> | Row | col 1 | \(\cdots\) | col 2 | middle | \(\cdots\) | col 3 | \(\cdots\) | col 4 |
> | --- | --- | --- | --- | --- | --- | --- | --- | --- |
> | Block 1, first row | \(s_{0,0}\) | \(\cdots\) | \(s_{0,n/k-1}\) | \(s_{2\eta,0}\) | \(\cdots\) | \(s_{2k\eta-2\eta,0}\) | \(\cdots\) | \(s_{2k\eta-2\eta,n/k-1}\) |
> | Block 1, middle | \(\vdots\) | | \(\vdots\) | \(\vdots\) | | \(\vdots\) | | \(\vdots\) |
> | Block 1, last row | \(s_{\eta-1,0}\) | \(\cdots\) | \(s_{\eta-1,n/k-1}\) | \(s_{3\eta-1,0}\) | \(\cdots\) | \(s_{2k\eta-\eta-1,0}\) | \(\cdots\) | \(s_{2k\eta-\eta-1,n/k-1}\) |
> | between blocks | | | | \(-\) | | | | |
> | Block 2, first row | \(s_{\eta,0}\) | \(\cdots\) | \(s_{\eta,n/k-1}\) | \(s_{3\eta,0}\) | \(\cdots\) | \(s_{2k\eta-\eta,0}\) | \(\cdots\) | \(s_{2k\eta-\eta,n/k-1}\) |
> | Block 2, middle | \(\vdots\) | | \(\vdots\) | \(\vdots\) | | \(\vdots\) | | \(\vdots\) |
> | Block 2, last row | \(s_{2\eta-1,0}\) | \(\cdots\) | \(s_{2\eta-1,n/k-1}\) | \(s_{4\eta-1,0}\) | \(\cdots\) | \(s_{2k\eta-1,0}\) (dark gray) | \(\cdots\) | \(s_{2k\eta-1,n/k-1}\) (dark gray) |
> | between block 2 and \(m\) | | | | \(=\) | | | | |
> | \(m\) | \(m_0\) | \(\cdots\) | \(m_{n/k-1}\) | \(m_{n/k}\) | \(\cdots\) | \(m_{(k-1)n/k}\) | \(\cdots\) | \(m_{n-1}\) |
>
> The brace labelled "\(n\) columns" spans the whole \(m\) row. In the middle column the entries and \(m_{n/k}\) are unshaded; \(m_0\), \(m_{n/k-1}\), \(m_{(k-1)n/k}\), \(m_{n-1}\) are in light gray cells. The "\(-\)" sign (between block 1 and block 2) and "\(=\)" sign (between block 2 and \(m\)) are printed under the middle column.

- \(\mathsf{Noise2Pt}(w)\) : given a polynomial \(w = w_0 + w_1 x + \cdots + w_{n-1} x^{n-1} \in R_q\) as input, first compute \(\tilde{w}_i = w_i - \frac{q+1}{2}\ \mathsf{mod}^{\pm}\ q\) for all \(i \in [n]\). Then, compute \(t_j = \sum_{i = j \bmod n/k} \lvert \tilde{w}_i \rvert\) for all \(j \in [\ell]\). Finally, set

  \[
  M_j = \begin{cases} 1, & \text{if } t_j < \frac{k \cdot (q-1)}{4}; \\ 0, & \text{otherwise,} \end{cases}
  \]

  and return \(M = (M_0, \ldots, M_{\ell-1}) \in \{0, 1\}^{\ell}\).

We have the following lemma for the above two algorithms.

**Lemma 3.** Let \(n, q, k, \eta \in \mathbb{Z}\) and \(v \in R_q^*\) be defined as above. If \(M\) is uniformly chosen from \(\{0, 1\}^{n/k}\), then the coefficient distribution of \(m = \mathsf{Pt2noise}(M, \eta)\) is identical to the binomial distribution \(B_\eta\). Moreover, if \(k\eta < \frac{q}{2}\), then for any \(m = \mathsf{Pt2noise}(M, \eta)\) and any polynomial \(e = e_0 + e_1 x + \cdots + e_{n-1} x^{n-1} \in R_q\) satisfying the following condition

\[
\left( \sum_{i = j \bmod n/k} \left\lvert e_i\ \mathsf{mod}^{\pm}\ q \right\rvert \right) < \frac{k \cdot (q-1)}{4} - k\frac{k\eta + 1}{2} \quad \text{for } i \in [n] \text{ and } j \in [n/k] \tag{1}
\]

<!-- PDF page 23 -->

we always have \(\mathsf{Noise2Pt}(v^{-1}m + e) = M\).

*Proof.* The first claim directly follows from the fact that \((s_0, \ldots, s_{2k\eta-2})\) are uniformly chosen from \(\{0, 1\}^{2n\eta - n/k}\), and given \((s_0, \ldots, s_{2k\eta-2})\), \(s_{2k\eta-1}\) is also uniformly distributed over \(\{0, 1\}^{n/k}\).

Let \(\bar{m}\) be a polynomial whose first \(n/k\) coefficients are \(M = (M_0, \ldots, M_{n/k-1}) \in \{0, 1\}^{n/k}\). We now show that \(v^{-1}m = v^{-1}\bar{m} + e' \in R_q\) for some \(\lVert e' \rVert_\infty \le \frac{k\eta+1}{2}\). Formally, let \(\bar{v} = (1 + x^{n/k} + \cdots + x^{(k-1)n/k})\), and \(u = u_0 + u_1 x + \cdots + u_{n-1} x^{n-1} = \bar{v}m\), we have that \(u_{in/k+j} = \sum_{t \le i} m_{tn/k+j} - \sum_{t > i}^{k-1} m_{tn/k+j}\) for all \(i \in [k], j \in [n/k]\). By the assumption that \(k\eta < \frac{q}{2}\), we have that \(u_{in/k+j} \in [-\frac{q-1}{2}, \frac{q-1}{2}]\) for all \(i \in [k], j \in [n/k]\). Moreover, using a routine calculation one can check that \(u_{in/k+j} = \sum_{t=0}^{k-1} m_{tn/k+j} = M_j \bmod 2\) for all \(i \in [k], j \in [n/k]\) by the definition of \(m\), and that there exists a polynomial \(e'\) such that \(u = 2e' + \bar{v}\bar{m}\) and \(\lVert e' \rVert_\infty \le \frac{k\eta+1}{2}\) by the definition of \(\bar{m}\). We immediately have \(w = v^{-1}m + e = v^{-1}\bar{m} + e' + e\) using the the fact that \(v^{-1} = \frac{q+1}{2}\bar{v}\).

Now, we continue the proof by considering the value of each \(M_j \in \{0, 1\}\) for \(j \in [n/k]\):

- \(M_j = 1\): we have that \(w_i = \frac{q+1}{2} + e'_i + e_i\) for all \(i = j \bmod n/k\), and that \(\tilde{w}_i = w_i - \frac{q+1}{2} = e'_i + e_i\ \mathsf{mod}^{\pm}\ q\). This means that

  \[
  t_j = \sum_{i = j \bmod n/k} \lvert \tilde{w}_i \rvert = \sum_{i = j \bmod n/k} \lvert e'_i + e_i\ \mathsf{mod}^{\pm}\ q \rvert < \frac{k \cdot (q-1)}{4},
  \]

  where the inequality holds because \(\sum_{i = j \bmod n/k} \lvert e_i\ \mathsf{mod}^{\pm}\ q \rvert < \frac{k \cdot (q-1)}{4} - k\frac{k\eta+1}{2}\) by assumption and \(\lVert e' \rVert_\infty \le \frac{k\eta+1}{2}\) as shown above. This shows that \(\mathsf{Noise2Pt}(w)\) will output \(M_j = 1\);
- \(M_j = 0\): we have that \(w_i = e'_i + e_i\) for all \(i = j \bmod n/k\), and that \(\tilde{w}_i = w_i - \frac{q+1}{2} = e'_i + e_i - \frac{q+1}{2}\ \mathsf{mod}^{\pm}\ q\). Since we have either \(e'_i + e_i = \lvert e'_i + e_i\ \mathsf{mod}^{\pm}\ q \rvert\) or \(e'_i + e_i = q - \lvert e'_i + e_i\ \mathsf{mod}^{\pm}\ q \rvert\), it is easy to check that \(\lvert \tilde{w}_i \rvert \ge \frac{q-1}{2} - \lvert e'_i + e_i\ \mathsf{mod}^{\pm}\ q \rvert\). This means that

  \[
  t_j = \sum_{i = j \bmod n/k} \lvert \tilde{w}_i \rvert \ge \sum_{i = j \bmod n/k} \left( \frac{q-1}{2} - \lvert e'_i + e_i\ \mathsf{mod}^{\pm}\ q \rvert \right) > \frac{k \cdot (q-1)}{4},
  \]

  and that \(\mathsf{Noise2Pt}(w)\) will output \(M_j = 0\). This completes the proof. \(\square\)

**Remark 6.** Since \(v^{-1}m + e = v^{-1}\bar{m} + e + e'\), the condition (1) in Lemma 3 can actually be relaxed to the following condition:

\[
\left( \sum_{i = j \bmod n/k} \left\lvert e_i + e'_i\ \mathsf{mod}^{\pm}\ q \right\rvert \right) < \frac{k \cdot (q-1)}{4} \quad \text{for } i \in [n] \text{ and } j \in [n/k]. \tag{2}
\]

### 4.2 Detailed Descriptions of NEV-PKE-OW and NEV-KEM-OW

Let \(n, q, k, \eta \in \mathbb{Z}\) and \(v \in R_q^*\) be defined as above. Let \(\chi_f, \chi_g, \chi_r\) be three distributions over \(R\). We now give our PKE scheme NEV-PKE-OW, which consists of the following three algorithms \((\mathsf{KeyGen}, \mathsf{Enc}, \mathsf{Dec})\):

<!-- PDF page 24 -->

- \(\textsf{NEV-PKE-OW.KeyGen}(1^\kappa)\): given the security parameter \(\kappa\) as inputs, randomly choose \(f' \xleftarrow{\$} \chi_f\) and \(g \xleftarrow{\$} \chi_g\) such that \(f = f' + v^{-1}\) and \(g \in R_q^*\) are invertible. Then, return the public key and secret key pair \((pk, sk) = (h = g/f, f) \in R_q \times R_q\).
- \(\textsf{NEV-PKE-OW.Enc}(pk, M)\): given the public key \(pk = h \in R_q\) and a plaintext \(M \in \{0, 1\}^{n/k}\) as inputs, sample \(r \xleftarrow{\$} \chi_r\) and \(m \xleftarrow{\$} \mathsf{Pt2noise}(M, \eta) \in R_q\). Then, compute and return the ciphertext \(c = hr + m\).

  In this document, we will frequently use the notation

  \[
  c = \textsf{NEV-PKE-OW.Enc}(pk, M; \rho),
  \]

  which means that we run the algorithm \(\textsf{NEV-PKE-OW.Enc}(pk, M)\) by using \(\rho \in \{0, 1\}^\kappa\) as the random seed to a secure pseudorandom generator (PRG) to generate the random coins to sample \(r \xleftarrow{\$} \chi_r\) and \(m \xleftarrow{\$} \mathsf{Pt2noise}(M, \eta) \in R_q\).
- \(\textsf{NEV-PKE-OW.Dec}(sk, C)\): given the secret key \(sk = f = f' + v^{-1} \in R_q^*\) and a ciphertext \(c \in R_q\) as inputs, compute \(u = fc\), and \(M' = \mathsf{Noise2Pt}(u)\). Finally, return the plaintext \(M' \in \{0, 1\}^{n/k}\).

**Correctness analysis.** Let \(\bar{m}\) be a polynomial whose first \(n/k\) coefficients are \(M = (M_0, \ldots, M_{n/k-1}) \in \{0, 1\}^{n/k}\). Then, we have \(v^{-1}m = v^{-1}\bar{m} + e' \in R_q\) for some \(\lVert e' \rVert_\infty \le \frac{k\eta+1}{2}\). Since we have the following decryption formula

\[
w = fc = gr + (f' + v^{-1})m = gr + f'm + v^{-1}m = \underbrace{gr + f'm + e'}_{=e''} + v^{-1}\bar{m},
\]

the decryption is correct as long as we set the parameters such that \(e'' = (e''_0, \ldots, e''_{n-1})\) satisfies

\[
\left( \sum_{i = j \bmod n/k} \left\lvert e''_i\ \mathsf{mod}^{\pm}\ q \right\rvert \right) < \frac{k \cdot (q-1)}{4} \quad \text{for all } i \in [n] \text{ and } j \in [n/k].
\]

by the condition (2) in Lemma 3.

For our concrete choices of parameters, we numerically compute a union bound on the probability of decryption failures by using an approach adapted from [5,11]. Formally, we are more interested in the case of \(k, n\) being powers of 2 and \(\chi_f, \chi_g, \chi_r\) being centrally symmetric distributions (namely, \(-\chi = \chi\)). By \(S = \mathbb{Z}[Y]/(Y^k + 1)\) we denote the \(2k\)-th cyclotomic ring, having rank \(k\) over \(\mathbb{Z}\). Since \(k \mid n\), we can view \(S\) as a subring of \(R = \mathbb{Z}[X]/(X^n + 1)\) by identifying \(Y = X^{n/k}\). In particular, an element \(a \in R\) can be identified to a vector \((\hat{a}_0, \ldots, \hat{a}_{n/k-1}) \in S^{n/k}\) such that

\[
a(X) = \hat{a}_0(X^{n/k}) + X\hat{a}_1(X^{n/k}) + \cdots + X^{n/k-1}\hat{a}_{n/k-1}(X^{n/k}).
\]

The coefficients of \(\hat{a}_j \in S\) exactly consists of \(a_j, a_{j+n/k}, \ldots, a_{j+(k-1)n/k}\) of \(a \in R\). Using the above notations, the condition for correct decryption can be restated as

\[
\lVert \hat{e}''_j \rVert_1 < \frac{k \cdot (q-1)}{4} \quad \text{for all } j \in [n/k].
\]

<!-- PDF page 25 -->

Furthermore, let \(y \in S\) be a polynomial ranges over all polynomials with \(\pm 1\) coefficients. Then, we have \(\lVert \hat{e}''_j \rVert_1 = \max_y \langle \hat{e}''_j, y \rangle\) and

\[
\Pr\left[ \lVert \hat{e}''_j \rVert_1 \ge \frac{k \cdot (q-1)}{4} \right] = \Pr\left[ \max_y \langle \hat{e}''_j, y \rangle \ge \frac{k \cdot (q-1)}{4} \right].
\]

By using a union bound, we have

\[
\Pr\left[ \lVert \hat{e}''_j \rVert_1 \ge \frac{k \cdot (q-1)}{4} \right] \le \sum_y \Pr\left[ \langle \hat{e}''_j, y \rangle \ge \frac{k \cdot (q-1)}{4} \right].
\]

Since \(e'' = gr + f'e + e'\), we have

\[
\hat{e}''_j = \sum_{i \in [n/k]} Y^{z_j} (\hat{g}_i \hat{r}_{(j-i) \bmod n/k} + \hat{f}'_i \hat{e}_{(j-i) \bmod n/k}) + \hat{e}'_j, \tag{3}
\]

where the powers \(z_j\) are integers. Since all \(\hat{g}_i, \hat{f}'_i, \hat{r}_i, \hat{e}_i\) have coefficients independently chosen from centrally symmetric distribution (which are invariant under multiplication by \(Y^{z_i}\) and by \(-1\)), we can numerically compute the probability

\[
\begin{aligned}
p_j &= \sum_y \Pr\left[ \langle \hat{e}''_j, y \rangle \ge \tfrac{k \cdot (q-1)}{4} \right] \\
&= \sum_y \Pr\left[ \left\langle \sum_{i \in [n/k]} (\hat{g}_i \hat{r}_i + \hat{f}'_i \hat{e}_i) + \hat{e}'_j, y \right\rangle \ge \tfrac{k \cdot (q-1)}{4} \right]
\end{aligned} \tag{4}
\]

by randomly choosing \(\hat{g}_i \xleftarrow{\$} \chi_g, \hat{f}'_i \xleftarrow{\$} \chi_f, \hat{r}_i \xleftarrow{\$} \chi_r, \hat{e}_i \xleftarrow{\$} B_\eta\). To address worst-case correctness across all possible messages (Definition 2), our numerical computation actually considers a distribution for \(\hat{e}_i = (\hat{e}_{i,0}, \hat{e}_{i,1}, \hat{e}_{i,2}, \hat{e}_{i,3})\), where the first three coefficients are independently drawn from \(B_\eta\). The last coefficient \(\hat{e}_{i,3}\), as defined by our message encoding algorithm \(\mathsf{Pt2noise}(M, \eta)\) (see Fig. 6), is drawn from either

\[
\begin{gathered}
\{ e - (e \bmod 2) : e \xleftarrow{\$} B_{\eta-1} + \mathcal{U}(\{0, 1\}) \} \\
\text{or} \\
\{ e - ((e+1) \bmod 2) : e \xleftarrow{\$} B_{\eta-1} + \mathcal{U}(\{0, 1\}) \},
\end{gathered} \tag{5}
\]

depending on the message bit \(M_i \in \{0, 1\}\) and the first three coefficients, with \(B_0 = 0\). Since the two distributions have the same zero expectation (and, except for \(\eta = 1\), the same variance \(\eta/2\)), the estimated failure probability obtained by our numerical computation is essentially independent of the message bits and matches the case \(\hat{e}_i \leftarrow B_\eta\)—which is equivalent to assuming \(M_i\) is uniformly random. This implies that our scheme is indeed robust against decryption failure attacks that use maliciously crafted messages.

Finally, by taking a union bound we can obtain an upper bound on the probability of decryption failures

\[
1 - \Pr\left[ \lVert \hat{e}''_j \rVert_1 < \frac{k \cdot (q-1)}{4} \text{ for all } j \in [n/k] \right] \le n/k \cdot p_j. \tag{6}
\]

<!-- PDF page 26 -->

It is worth to note that the above analysis does not rely on extra assumption on the coefficients distribution of the final error term \(e''\), and gives a very conservative upper bound on the probability of decryption failures. In particular, it does not need the identically and independently distributed assumption on the coefficients of \(e''\), which is usually used to simplify the analysis of lattice encryption schemes but was disproved both theoretically and practically in [42]. In fact, our numerical computation shows that, under the independence assumption, even for our simple vector decoding that relies solely on the correlation among four coefficients, the estimated failure probability can be reduced by a factor of up to \(2^{16}\) for our concrete choice of parameters given in Sec. 5.

**Remark 7 (Supporting Ciphertext Compression).** Since \(h \in R_q^*\), the ciphertext in \(\textsf{NEV-PKE-OW.Enc}(pk, M)\) can be equivalently written as \(c' = h^{-1}m + r\). In this form, decryption proceeds by first multiplying \(c'\) by \(g\), yielding the same decryption formula as before. This conceptual change does not affect the security or correctness analysis. A convenient feature of this formulation is that it naturally supports existing rounding-like compression techniques for ciphertexts. Such techniques essentially introduce an additional error term \(e'\) into the ciphertext, which can be directly absorbed into \(r\), i.e., \(c' = h^{-1}m + r + e' = h^{-1}m + r'\). This property also extends to other schemes in the NEV family.

However, rounding-like techniques may introduce significant uncertainties into rigorous security analysis (e.g., rounding-based assumptions [55,56]) and correctness analysis (e.g., heuristic independence assumptions [11]). They may also raise patent issues. Therefore, we believe that the non-compression version is a better choice for standardization. Nevertheless, to illustrate the efficiency gains achievable for NEV-AKE under these techniques, we also provide concrete parameters for the compressed variant based on rounding-like assumptions (namely, sspRLWR), denoted as NEV-AKE-C1\(^*\), NEV-AKE-C2\(^*\), and NEV-AKE-C3\(^*\) (see Sec. 5). These are intended for those who are comfortable with the aforementioned weaknesses.

**Extension to OW-CPA KEM.** The above NEV-PKE-OW scheme can be easily extended to obtain the NEV-KEM-OW scheme with slightly better computational performance by replacing \(m \xleftarrow{\$} \mathsf{Pt2noise}(M, \eta) \in R_q\) with \(m \xleftarrow{\$} B_\eta\) in the encryption algorithm. Specifically, NEV-KEM-OW.KeyGen is the same as NEV-PKE-OW.KeyGen, except that NEV-KEM-OW.Enc and NEV-KEM-OW.Dec are constructed as follows:

- \(\textsf{NEV-KEM-OW.Encap}(pk)\): On input \(pk = h \in R_q\), sample \(r \xleftarrow{\$} \chi_r\) and \(m \xleftarrow{\$} B_\eta\), compute a ciphertext \(c := hr + m \in R_q\) and a key \(K := \mathsf{Ext}(\bar{v}m \bmod 2)\), where \(\bar{v} = 1 + x^{n/k} + \cdots + x^{(k-1)n/k}\) and \(\mathsf{Ext}\) is a function that returns the first \(n/k\) coefficients of its input. Finally, output \((c, K)\).
- \(\textsf{NEV-KEM-OW.Decap}(sk, c)\): On input the secret key \(sk = f = f' + v^{-1} \in R_q^*\) and a ciphertext \(c \in R_q\), compute \(u = fc\) and \(K \leftarrow \mathsf{Noise2Pt}(u)\), and output a key \(K \in \{0, 1\}^{n/k}\).

In fact, NEV-KEM-OW.Decap is identical to NEV-PKE-OW.Dec, except for modifying the notation and terminology to comply with the definition of KEM. For correctness, by the definition of \(\mathsf{Ext}\) and \(\mathsf{Noise2Pt}\), it is easy to check that \(\mathsf{Ext}(\bar{v}m \bmod\)

<!-- PDF page 27 -->

2) = \(\mathsf{Noise2Pt}(v^{-1}m)\). Note that the slight modification of the encryption algorithm has no impact on the provable security of the scheme, as the distribution of \(m \xleftarrow{\$} \mathsf{Pt2noise}(M, \eta) \in R_q\) is essentially identical to that of \(m \xleftarrow{\$} B_\eta\), when \(M\) is uniformly distributed over \(\{0, 1\}^{n/k}\). In other words, the provable security of NEV-PKE-OW straightforwardly implies that of NEV-KEM-OW.

## 5 Concrete Parameters

To select the parameter sets for the NEV-AKE protocol, we only need to choose the concrete parameters for the NEV-KEM-OW and NEV-PKE-OW schemes. In Table 2, we select six parameter sets, divided into three groups of two: "NEV-AKE-C1/C2/C3" (*compact*) and "NEV-AKE-R1/R2/R3" (*recommended*), each targeted \(\ge\)128/256/512-bit classical security (and \(\ge\)80/128/256-bit quantum security). The 4th and 5th columns give the distributions used for key generation and encryption. For the parameter sets NEV-AKE-C1\(^*\)/C2\(^*\)/C3\(^*\), we incorporate the conceptual modification described in Remark 7: the ciphertext is compressed from \(R_{769}\) to \(R_{256}\) via

\[
c' = \left\lfloor h^{-1}m \cdot \tfrac{256}{769} \right\rceil_{256}.
\]

The resulting distribution \(\mathcal{T}^*_{1/3}\), obtained by rounding from \(\mathbb{Z}_{769}\) to \(\mathbb{Z}_{256}\), closely approximates \(\mathcal{T}_{1/3}\). This compression reduces the ciphertext size by roughly 16.7%, but at the cost of introducing a rounding-based hardness assumption and requiring an implicit rejection strategy for the security proof. As an alternative, one may forgo compression entirely and instead set \(c' = h^{-1}m + r\) with \(r \leftarrow \mathcal{T}_{1/3}\), thus relying on more standard hardness assumptions for both security and correctness. The uncompressed variants, denoted "NEV-AKE-C1/C2/C3", differ from the compressed "NEV-AKE-C1\(^*\)/C2\(^*\)/C3\(^*\)" sets only in using \(\mathcal{T}_{1/3}\) instead of the rounded \(\mathcal{T}^*_{1/3}\). Their ciphertext size matches the public key size, and their estimated security and decryption failure rates remain essentially the same as those of the compressed versions. Therefore, the parameter sets for "NEV-AKE-C1\(^*\)/C2\(^*\)/C3\(^*\)" are the same as the ones for "NEV-AKE-C1/C2/C3" shown in Table 2.

The 6th column presents the decryption failure probability, which is computed by using a python script following the analysis given in Sec 4.2.<sup>9</sup> We set our decryption failure probabilities \(< 2^{-128}\) with some margin so that it is infeasible to obtain a single decryption failure using at most \(2^{80}\) decryption queries (see the directional failure boosting attacks [21] and Sec. 9.5). The 7-10th columns give the concrete security estimates for the hardness of NTRU and RLWE using the core-SVP model [5], where C/Q denotes the lowest classical/quantum security bits. In the last column, we also present the estimated security bits in a (refined) MATZOV model (see MATZOV\(^\dagger\) in Sec. 9.1) recently shown to have lowered the

<sup>9</sup> For the NEV-AKE-C1/C2/C3 parameter sets, both the security analysis and the decryption failure computation rely on the same heuristic assumption commonly adopted in rounding-based schemes like Kyber [11]: namely, that each coefficient of the rounding error is randomly and independently distributed. This assumption is distinct from the independence-of-coefficient-failures heuristic, which assumes that decryption failures are identically and independently distributed across coefficients—an assumption that has been disproven both theoretically and empirically [22]. In contrast, the security and correctness analyses for all other parameter sets are completely heuristic-free.

<!-- PDF page 28 -->

concrete security estimates of Kyber below the NIST requirements [15]. Given the recent progress of dual-hybrid LWE attacks, we believe it is prudent to consider the (refined) MATZOV model in concrete security estimates as also commented in [33]. Table 2 shows that the MATZOV hybrid dual attack largely determines the hardness of the RLWE problem. Although this type of dual attack is not directly applicable to NTRU problems, we believe that selecting NTRU parameters solely based on this assumption would not be a conservative approach. Therefore, we *recommend* using the NEV-AKE-R1, NEV-AKE-R2, and NEV-AKE-R3 parameter sets to ensure that NTRU remains hard even if some variant of the MATZOV hybrid dual attack were to affect the NTRU setting.

**Table 2:** Concrete Parameter Sets for NEV-AKE

| Parameter set | \(n\) | \(q\) | Key Dist. (\(\chi_f, \chi_g\)) | Enc Dist. (\(\chi_r, \chi_e\)) | Dec. Failure | NTRU Hardness Primal (C,Q) | RLWE Hardness (C,Q) / Primal | RLWE Hardness (C,Q) / Dual | RLWE Hardness (C,Q) / MATZOV\(^\dagger\) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| NEV-AKE-C1\(^*\) | 512 | 769 | \((B_1, B_2)\) | \((\mathcal{T}^*_{1/3}, B_2)\) | \(2^{-160}\) | (132,116) | (135,118) | (133,117) | **(129,103)** |
| **NEV-AKE-R1** | 512 | 1409 | \((B_3, B_3)\) | \((B_3, B_3)\) | \(2^{-133}\) | (135,119) | (135,119) | (133,117) | **(134,107)** |
| NEV-AKE-C2\(^*\) | 1024 | 769 | \((B_1, \mathcal{T}_{1/8})\) | \((\mathcal{T}^*_{1/3}, B_2)\) | \(2^{-162}\) | (266,234) | (300,264) | (297,261) | **(268,217)** |
| **NEV-AKE-R2** | 1024 | 1409 | \((B_2, B_2)\) | \((B_2, B_2)\) | \(2^{-158}\) | (284,250) | (284,250) | (282,248) | **(261,211)** |
| NEV-AKE-C3\(^*\) | 2048 | 769 | \((\mathcal{T}_{1/8}, \mathcal{T}_{1/8})\) | \((\mathcal{T}^*_{1/3}, B_1)\) | \(2^{-163}\) | (546,480) | (610,537) | (607,534) | **(521,410)** |
| **NEV-AKE-R3** | 2048 | 1409 | \((\mathcal{T}_{1/3}, \mathcal{T}_{1/3})\) | \((\mathcal{T}_{1/3}, B_2)\) | \(2^{-147}\) | (583,513) | (596,525) | (592,521) | **(526,424)** |

## 6 Implementation Details

We have implemented our NEV-AKE protocol on a x86 platform. We provide a reference C implementation and a vector-optimized version (AVX2 for x86). The following details focus on the implementation choices that most affect performance, specifically for our recommended parameter sets (NEV-R-1/2/3) on x86.

### 6.1 Partial NTT Multiplication

One costly arithmetic operation in NEV-AKE is to do polynomial multiplication in \(R_q\). Since the use of small modulus, we cannot apply full NTT multiplications in \(R_q = \mathbb{Z}[x]/(x^n + 1)\). But because \(q - 1 \bmod 128 = 1\) for \(q = 1409\), we can still speedup polynomial multiplications by first splitting the polynomials in \(R_q\) to a set of sub-polynomials in \(R'_q = \mathbb{Z}_q[y]/(y^{64} + 1)\) and then realize a single polynomial multiplication in \(R_q\) by using a number of polynomial multiplications in \(R'_q = \mathbb{Z}_q[y]/(y^{64} + 1)\), which in turn can be done efficiently using full NTT multiplications.<sup>10</sup> Taking \(n = 512\) as an example, by letting \(y = x^4\) we can split any two polynomials \(a, b \in R_q = \mathbb{Z}[x]/(x^{512} + 1)\) as follows:

\[
\begin{aligned}
a(x) &= a_0(y) + xa_1(y) + x^2 a_2(y) + x^3 a_3(y) + x^4 a_4(y) + x^5 a_5(y) + x^6 a_6(y) + x^7 a_7(y), \\
b(x) &= b_0(y) + xb_1(y) + x^2 b_2(y) + x^3 b_3(y) + x^4 b_4(y) + x^5 b_5(y) + x^6 b_6(y) + x^7 b_7(y),
\end{aligned}
\]

<sup>10</sup> For \(q \in \{769, 3329\}\), we have \(q \bmod 256 = 1\), and the ring \(R'_q = \mathbb{Z}_q[y]/(y^{128} + 1)\) can be used to speed up multiplications.

<!-- PDF page 29 -->

where all the \(a_i\)'s and \(b_i\)'s are polynomials in \(R'_q = \mathbb{Z}_q[y]/(y^{64} + 1)\). Since multiplications between \(a_i\)'s and \(b_j\)'s can be done using full NTT multiplications in \(R'_q\), we can realize the multiplication between \(a(x)\) and \(b(x)\) by roughly using 64 NTT multiplications in \(R'_q = \mathbb{Z}_q[y]/(y^{64} + 1)\). We can save more NTT multiplications in \(R'_q\) by using the Karatsuba method as observed in [73].

In the following, we fix \(q = 1409\) to describe the implementation details. To facilitate the above polynomial multiplications, we directly represent each polynomial in \(R_q = \mathbb{Z}[x]/(x^n + 1)\) by simply concatenating the coefficient vectors of its split sub-polynomials, which are almost for free when all the coefficients are identically chosen from the same distribution. Moreover, we will keep the split sub-polynomials for the public key, secret key and ciphertext in their NTT forms to save some forward and inverse NTT operations in \(R'_q = \mathbb{Z}_q[y]/(y^{64} + 1)\).

Let \(\zeta \in \mathbb{Z}_q\) is a primitive 128-th root of unity modulo \(q = 1409\). Define \(\mathrm{BitRev}_6(k)\) to be the integer represented by bit-reversing the unsigned 6-bit value that corresponds to the input integer \(k \in \{0, \ldots, 63\}\). Specifically, if \(k = k_0 + 2k_1 + 4k_2 + \cdots + 32k_5\) with \(k_i \in \{0, 1\}\), then \(\mathrm{BitRev}_6(k) = k_5 + 2k_5 + 4k_4 + \cdots + 32k_0\). The NTT and \(\mathrm{NTT}^{-1}\) algorithms are defined in Algorithm 5 and 6.

**Algorithm 5:** \(\mathrm{NTT}(f)\)

**Input:** array \(f \in \mathbb{Z}_q^n\) \
**Output:** array \(\hat{f} \in \mathbb{Z}_q^n\) \
1 \(\hat{f} := f\) \
2 **for** \(i := 0; i < n; i := i + 64\) **do** \
3 &emsp;\(k := 0\) \
4 &emsp;**for** \(\mathit{len} := 32; \mathit{len} > 1; \mathit{len} := \mathit{len}/2\) **do** \
5 &emsp;&emsp;**for** \(\mathit{start} := 0; \mathit{start} < 64; \mathit{start} := \mathit{start} + \mathit{len}\) **do** \
6 &emsp;&emsp;&emsp;\(\mathrm{zeta} := \zeta^{\mathrm{BitRev}_6(k)} \bmod q\) \
7 &emsp;&emsp;&emsp;\(k := k + 1\) \
8 &emsp;&emsp;&emsp;**for** \(j := \mathit{start}; j < \mathit{start} + \mathit{len}; j + +\) **do** \
9 &emsp;&emsp;&emsp;&emsp;\(t := \mathrm{zeta} \cdot \hat{f}[i + j + \mathrm{len}]\) \
10 &emsp;&emsp;&emsp;&emsp;\(\hat{f}[i + j + \mathrm{len}] := \hat{f}[i + j] - t\) \
11 &emsp;&emsp;&emsp;&emsp;\(\hat{f}[i + j] := \hat{f}[i + j] + t\) \
12 &emsp;&emsp;&emsp;**end** \
13 &emsp;&emsp;**end** \
14 &emsp;**end** \
15 **end** \
16 **return** \(\hat{f}\)

<!-- PDF page 30 -->

**Algorithm 6:** \(\mathrm{NTT}^{-1}(\hat{f})\)

**Input:** array \(\hat{f} \in \mathbb{Z}_q^n\) \
**Output:** array \(f \in \mathbb{Z}_q^n\) \
1 \(f := \hat{f}\) \
2 **for** \(i := 0; i < n; i := i + 64\) **do** \
3 &emsp;\(k := 63\) \
4 &emsp;**for** \(\mathit{len} := 1; \mathit{len} \le 64; \mathit{len} := 2 \cdot \mathit{len}\) **do** \
5 &emsp;&emsp;**for** \(\mathit{start} := 0; \mathit{start} < 64; \mathit{start} := \mathit{start} + \mathit{len}\) **do** \
6 &emsp;&emsp;&emsp;\(\mathrm{zeta} := \zeta^{\mathrm{BitRev}_6(k)} \bmod q\) \
7 &emsp;&emsp;&emsp;\(k := k - 1\) \
8 &emsp;&emsp;&emsp;**for** \(j := \mathit{start}; j < \mathit{start} + \mathit{len}; j + +\) **do** \
9 &emsp;&emsp;&emsp;&emsp;\(t := f[i + j]\) \
10 &emsp;&emsp;&emsp;&emsp;\(f[i + j] := t + f[i + j + \mathrm{len}]\) \
11 &emsp;&emsp;&emsp;&emsp;\(f[i + j + \mathrm{len}] := \mathrm{zeta} \cdot (t - f[i + j + \mathrm{len}])\) \
12 &emsp;&emsp;&emsp;**end** \
13 &emsp;&emsp;**end** \
14 &emsp;**end** \
15 **end** \
16 \(f := f \cdot 1387 \bmod q\) ; `// multiply every entry by` \(1387 \equiv 64^{-1} \bmod q\) \
17 **return** \(f\)

### 6.2 Partial NTT Inversion

The other costly arithmetic operation is to do polynomial inversion in \(R_q\) to generate the public key. Note that if we can do full NTT multiplications in \(R_q\), this operation can be simply done by using \(n\) inversions in \(\mathbb{Z}_q\) using the NTT representation. Fortunately, we can still speedup this operation by making full use of partial NTT multiplications given above as shown in [28]. Specifically, given a polynomial \(f \in R_q = \mathbb{Z}_q[x]/(x^n + 1)\), by letting \(z = x^2\) we can first use Karatsuba with an even/odd split to obtain two sub-polynomials in \(\hat{R}_q = \mathbb{Z}_q[z]/(z^{n/2} + 1)\):

\[
f(x) = f_0(z) + xf_1(z).
\]

Then, the inversion of \(f\) in \(R_q\) can be done using one polynomial multiplication in \(R_q\) and one polynomial inversion in \(\hat{R}_q\) because

\[
\frac{1}{f(x)} = \frac{f_0(z) - xf_1(z)}{(f_0(z) + xf_1(z))(f_0(z) - xf_1(z))} = \frac{f_0(z) - xf_1(z)}{f_0^2(z) - zf_1^2(z)}.
\]

By repeating this process, we can finally reduce the inversion of \(f\) to a few polynomial multiplications in \(R_q\) and a single polynomial inversion in \(R'_q = \mathbb{Z}_q[y]/(y^{64} + 1)\), which in turn can be done using 64 inversions in \(\mathbb{Z}_q\).

### 6.3 Symmetric Primitives

In our default implementations, we use SHA3 and SHAKE256 as the hash function and the Pseudo-Random Generator (PRG), respectively, which are the same as

<!-- PDF page 31 -->

that of NTRU in the NIST PQC submissions and the NIST ML-KEM standard. Given an input bit string \(N\) and an output length \(d\), the function \(\mathrm{Keccak}[c](N, d)\) is defined as [54], we define four hash functions as follows:

\(\text{Hash-128}\ (M) = \mathrm{Keccak}[256](M\Vert 01, 128)\);
\(\text{Hash-256}\ (M) = \mathrm{Keccak}[512](M\Vert 01, 256) = \text{SHA3-256}(M)\);
\(\text{Hash-512}\ (M) = \mathrm{Keccak}[1024](M\Vert 01, 512) = \text{SHA3-512}(M)\).
\(\text{Hash-1024}(M) = \mathrm{Keccak}[1024](M\Vert 01, 1024)\).

Then, we define three key-derivation functions as follows:

\(\text{XOF-128}\ (M, d) = \mathrm{Keccak}[256](M\Vert 1111, 128) = \text{SHAKE128}(M, 128)\);
\(\text{XOF-256}\ (M, d) = \mathrm{Keccak}[512](M\Vert 1111, 256) = \text{SHAKE256}(M, 256)\);
\(\text{XOF-512}\ (M, d) = \mathrm{Keccak}[1024](M\Vert 1111, 512)\).

The instantiating of PRG, \(H_1\), \(H_2\), and \(H_3\) is listed in Table 3.

**Table 3:** Instantiating of PRG

|  | \(\mathrm{PRG}(M, d)\) | \(H_1(M)\) | \(H_2(M)\) | \(H_3(M)\) |
| --- | --- | --- | --- | --- |
| NEV-AKE-512 | \(\text{XOF-128}(M, d)\) | \(\text{Hash-128}(M)\) | \(\text{Hash-256}\ (M)\) | \(\text{XOF-128}(M,128)\) |
| NEV-AKE-1024 | \(\text{XOF-256}(M, d)\) | \(\text{Hash-256}(M)\) | \(\text{Hash-512}\ (M)\) | \(\text{XOF-256}(M,256)\) |
| NEV-AKE-2048 | \(\text{XOF-512}(M, d)\) | \(\text{Hash-512}(M)\) | \(\text{Hash-1024}(M)\) | \(\text{XOF-512}(M,512)\) |

### 6.4 Encoding of \(R_q\) Elements

We use the function \(\mathsf{Encode}_{16}\) (Algorithm 11) to store 16 elements in \(R_q\) to the byte form. In particular, we encode coefficients by groups of 16 in 168 bits: each 2 coefficients are encoded into a 21-bit integer which bases \(q = 1409\) (For \(q = 769\), we can pack 5 coefficients in \(\mathbb{Z}_{769}\) into a 48-bit integer [71]). For \(n = 512\), this will lead to a reduction of 32 bytes in storing a polynomial in \(R_q\). The decoding function \(\mathsf{Decode}_{16}\) in Algorithm 12 uses a fact that \(\lfloor(1524119 * x)/2^{31}\rfloor = \lfloor x/1409\rfloor\) for any \(x\) in \(2^{21}\) to recover the coefficients. For any \(n\) coefficients, we pack them to bytes in a usual method as shown in Algorithm 13 and 14. Algorithms 7-10 are intermediate procedures for converting between bit strings, byte strings, and integers.

**Algorithm 7:** \(\mathsf{BitsToBytes}(y)\)

**Input:** a bit string \(y\) of length \(\alpha\). \
**Output:** a byte string \(z\) of length \(\lceil\alpha/8\rceil\). \
1 \(z \in \mathcal{B}^{\lceil\alpha/8\rceil} := 0^{\lceil\alpha/8\rceil}\); \
2 **for** \(i\) *from* 0 *to* \(\alpha - 1\) **do** \
3 &emsp;\(z\,[\lfloor i/8\rfloor] := z\,[\lfloor i/8\rfloor] + y[i] \cdot 2^{i \bmod 8}\); \
4 **end** \
5 **return** \(z\);

<!-- PDF page 32 -->

**Algorithm 8:** \(\mathsf{BytesToBits}(z)\)

**Input:** a byte string \(z\) of length \(\alpha\). \
**Output:** a bit string \(y\) of length \(8\alpha\). \
1 **for** \(i\) *from* 0 *to* \(\alpha - 1\) **do** \
2 &emsp;**for** \(j\) *from* 0 *to* 7 **do** \
3 &emsp;&emsp;\(y[8i + j] := z[i] \bmod 2\); \
4 &emsp;&emsp;\(z[i] := \lfloor z[i]/2\rfloor\); \
5 &emsp;**end** \
6 **end** \
7 **return** \(y\);

**Algorithm 9:** \(\mathsf{BitsToInteger}(y, \alpha)\)

**Input:** a positive integer \(\alpha\) and a bit string \(y\) of length \(\alpha\). \
**Output:** a nonnegative integer \(x\). \
1 \(x := 0\); \
2 **for** \(i\) *from* 1 *to* \(\alpha\) **do** \
3 &emsp;\(x := 2x + y[\alpha - i]\); \
4 **end** \
5 **return** \(x\);

**Algorithm 10:** \(\mathsf{IntegerToBits}(x, \alpha)\)

**Input:** a nonnegative integer \(x\) and a positive integer \(\alpha\). \
**Output:** a bit string \(y\) of length \(\alpha\). \
1 **for** \(i\) *from* 0 *to* \(\alpha - 1\) **do** \
2 &emsp;\(y[i] := x \bmod 2\); \
3 &emsp;\(x := \lfloor x/2\rfloor\); \
4 **end** \
5 **return** \(y\);

**Algorithm 11:** \(\mathsf{Encode}_{16}(a_0, a_1, \dots, a_{15})\)

**Input:** integer \(a_0, a_1, \dots, a_{15} \in \mathbb{Z}_q\) \
**Output:** bit array \(b \in \{0, 1\}^{168}\) \
1 **for** \(i\) *from* 0 *to* 7 **do** \
2 &emsp;\(t_i \in \mathbb{Z} := a_{2i+1}q + a_{2i}\); \
3 **end** \
4 \(b := \mathsf{IntegerToBits}(t_0, 21)\vert\vert \dots \vert\vert\mathsf{IntegerToBits}(t_7, 21)\); \
5 **return** \(b\);

<!-- PDF page 33 -->

**Algorithm 12:** \(\mathsf{Decode}_{16}(B)\)

**Input:** byte array \(B \in \mathcal{B}^{21}\) \
**Output:** integer array \((a_0, a_1, \dots, a_{15}) \in \mathbb{Z}_q^{16}\) \
1 \(t_0 \in \mathbb{Z} := (B[2] \bmod 32) \cdot 2^{16} + B[1] \cdot 2^8 + B[0]\); \
2 \(t_1 \in \mathbb{Z} := (B[5] \bmod 4) \cdot 2^{19} + B[4] \cdot 2^{11} + B[3] \cdot 2^3 + \lfloor B[2]/32\rfloor\); \
3 \(t_2 \in \mathbb{Z} := (B[7] \bmod 128) \cdot 2^{14} + B[6] \cdot 2^6 + \lfloor B[5]/4\rfloor\); \
4 \(t_3 \in \mathbb{Z} := (B[10] \bmod 16) \cdot 2^{17} + B[9] \cdot 2^9 + B[8] \cdot 2 + \lfloor B[7]/128\rfloor\); \
5 \(t_4 \in \mathbb{Z} := (B[13] \bmod 2) \cdot 2^{20} + B[12] \cdot 2^{12} + B[11] \cdot 2^4 + \lfloor B[10]/16\rfloor\); \
6 \(t_5 \in \mathbb{Z} := (B[15] \bmod 64) \cdot 2^{15} + B[14] \cdot 2^7 + \lfloor B[13]/2\rfloor\); \
7 \(t_6 \in \mathbb{Z} := (B[18] \bmod 8) \cdot 2^{18} + B[17] \cdot 2^{10} + B[16] \cdot 2^2 + \lfloor B[15]/64\rfloor\); \
8 \(t_7 \in \mathbb{Z} := B[20] \cdot 2^{13} + B[19] \cdot 2^5 + \lfloor B[18]/8\rfloor\); \
9 **for** \(i\) *from* 0 *to* 7 **do** \
10 &emsp;\(a_{2i+1} := \lfloor t_i \cdot 1524119/2^{31}\rfloor\); \
11 &emsp;\(a_{2i} := r - a_{2i+1} \cdot 1409\); \
12 **end** \
13 **return** \((a_0, a_1, \dots, a_{15})\);

**Algorithm 13:** \(\mathsf{PolyToBytes}(a)\)

**Input:** polynomial \(a \in R_q\) \
**Output:** integer array \(B \in \mathcal{B}^{21\cdot\lfloor n/16\rfloor+\lceil 11\cdot(n \bmod 16)/8\rceil}\) \
1 \(i := 0\); \
2 **for** ; \(i < \lfloor n/6\rfloor\); \(i := i + +\) **do** \
3 &emsp;\(b = b\vert\vert\mathsf{Encode}_{16}(a_{16i}, a_{16i+1}, \dots, a_{16i+15})\); \
4 **end** \
5 **for** \(j := 0\); \(j < n \bmod 16\); \(j := j + +\) **do** \
6 &emsp;\(b = b\vert\vert\mathsf{IntegerToBits}(a_{16i+j}, 11)\); \
7 **end** \
8 \(B := \mathsf{BitsToBytes}(b)\); \
9 **return** \(B\);

**Algorithm 14:** \(\mathsf{PolyFromBytes}(a)\)

**Input:** integer array \(B \in \mathcal{B}^{21\cdot\lfloor n/16\rfloor+\lceil 11\cdot(n \bmod 16)/8\rceil}\) \
**Output:** polynomial \(a \in R_q\) \
1 \(i := 0\); \
2 **for** ; \(i < \lfloor n/16\rfloor\); \(i := i + +\) **do** \
3 &emsp;\((a_{16i}, \cdots, a_{16i+15}) := \mathsf{Decode}_{16}(B[21i], \cdots, B[21i + 20])\); \
4 **end** \
5 \(z := \mathsf{BytesToBits}(B[21i], \cdots, B[21i + \lceil 11 \cdot (n \bmod 16)/8\rceil - 1])\); \
6 \((a_{16i}, \cdots, a_{n-1}) := \mathsf{BitsToInteger}(z, 11)\); \
7 **return** \(B\);

<!-- PDF page 34 -->

### 6.5 Sampling Algorithms

The algorithms of NEV-AKE require two sampling subroutines Binomial Distribution (Algorithm 15) and Ternary Distribution (Algorithm 16-17) . Both of these algorithms can be used to convert a stream of uniformly random bytes into a sample from some desired distribution. These algorithms will be invoked with a stream of pseudorandom bytes as the input. Algorithm 18 is used to determine which distribution is adopted according to Table 2.

**Algorithm 15:** \(\mathrm{CBD}_\eta(B)\)

**Input:** byte array \(B \in \mathcal{B}^{\lceil n\eta/4\rceil}\). \
**Output:** array \(f \in \mathbb{Z}_q^n\). \
1 \(b := \mathsf{BytesToBits}_q(B)\); \
2 **for** \(i := 0;\, i < n;\, i + +\) **do** \
3 &emsp;\(x := \sum_{j=0}^{\eta-1} b[2i\eta + j]\); \
4 &emsp;\(y := \sum_{j=0}^{\eta-1} b[2i\eta + \eta + j]\); \
5 &emsp;\(f[i] := (x - y) \bmod q\); \
6 **end** \
7 **return** \(f\);

**Algorithm 16:** \(\mathsf{Ternary}_{1/8}(\rho, N)\)

**Input:** byte array \(B \in \mathbb{B}^{\lceil n/4\rceil}\). \
**Output:** array \(f \in \mathbb{Z}_q^n\). \
1 \(B := \mathrm{PRG}(\rho\vert\vert N, \lceil n/4\rceil + \lceil n/8\rceil)\); \
2 \(f := \mathsf{CBD}_1(B[0], \cdots, B[\lceil n/4\rceil - 1])\); \
3 **for** \(i := 0;\, i < \lceil n/8\rceil;\, i + +\) **do** \
4 &emsp;\(a := B[\lceil n/4\rceil + i]\); \
5 &emsp;**for** \(i := 0;\, i < \lceil n/8\rceil;\, i + +\) **do** \
6 &emsp;&emsp;\(b := \mathsf{AND}(a \gg j, 1)\); \
7 &emsp;&emsp;\(f[8i + j] := \mathsf{AND}(f[8i + j], -b)\); \
8 &emsp;**end** \
9 **end** \
10 **return** \(f\);

<!-- PDF page 35 -->

**Algorithm 17:** \(\mathsf{Ternary}_{1/3}(\rho, N)\)

**Input:** byte array \(B\). \
**Output:** array \(f \in \mathbb{Z}_q^n\). \
1 \(\text{ctx} := \text{PRG.Init}()\); \
2 \(\text{ctx} := \text{PRG.Absorb}(\text{ctx}, \rho\vert\vert N)\); \
3 **while** \(j < n\) **do** \
4 &emsp;\(z := \text{PRG.Squeeze}(\text{ctx}, 1)\); \
5 &emsp;\(r := \mathsf{BytesToInteger}(z, 1)\); \
6 &emsp;**if** \(r < 243\) **then** \
7 &emsp;&emsp;**for** \(i := 0; i < 5\) **and** \(j < n; i + +\) **do** \
8 &emsp;&emsp;&emsp;\(a := \lfloor r/3\rfloor\) ; \
9 &emsp;&emsp;&emsp;\(f[j] := 1 - (r - 3a)\) ; \
10 &emsp;&emsp;&emsp;\(r := a\); \
11 &emsp;&emsp;&emsp;\(j := j + 1\); \
12 &emsp;&emsp;**end** \
13 &emsp;**end** \
14 **end** \
15 **return** \(f\);

**Algorithm 18:** \(\mathsf{SamplePoly}_\chi(\rho, N)\)

**Input:** byte array \(B\). \
**Output:** array \(f \in \mathbb{Z}_q^n\). \
1 **if** \(\chi = B_\eta\) **then** \
2 &emsp;\(B := \mathrm{PRG}(\rho\vert\vert N, \lceil n\eta/4\rceil)\); \
3 &emsp;\(f := \mathsf{CBD}_\eta(B)\); \
4 **end** \
5 **else if** \(\chi = \mathcal{T}_{1/8}\) **then** \
6 &emsp;\(f := \mathsf{Ternary}_{1/8}(\rho, N)\); \
7 **end** \
8 **else if** \(\chi = \mathcal{T}_{1/3}\) **then** \
9 &emsp;\(f := \mathsf{Ternary}_{1/3}(\rho, N)\); \
10 **end** \
11 **return** \(f\);

### 6.6 The NEV-PKE-OW and NEV-KEM-OW Schemes

This section first describes the NEV-PKE-OW scheme. It is an initialization of the PKE scheme described in Sec. 4.2. NEV-PKE-OW consists of four algorithms: NEV-PKE-OW.KeyGen (Algorithm 19), NEV-PKE-OW.Enc_internal (Algorithm 20), NEV-PKE-OW.Enc (Algorithm 21), and NEV-PKE-OW.Dec (Algorithm 22).

<!-- PDF page 36 -->

**Algorithm 19:** NEV-PKE-OW.KeyGen()

**Output:** public key \(pk\), secret key \(sk\). \
1 \(rnd \xleftarrow{\$} \mathcal{B}^{\kappa/8}\); \
2 \(\sigma := H_1(rnd)\); \
3 \(N := 0\); \
4 \(g := \mathsf{SamplePoly}_{\chi_g}(\sigma, N)\); \
5 \(N := N + 1\); \
6 **if** \(g\) *is not invertible* **then** \
7 &emsp;**go back to step 4**; \
8 **end** \
9 \(f' := \mathsf{SamplePoly}_{\chi_f}(\sigma, N)\); \
10 \(N := N + 1\); \
11 \(f := f' + v^{-1}\); \
12 **if** \(f\) *is not invertible* **then** \
13 &emsp;**go back to step 9**; \
14 **end** \
15 \(\hat{g} := \mathsf{NTT}(g)\); \
16 \(\hat{f} := \mathsf{NTT}(f)\); \
17 \(f^{\hat{-1}} := \mathsf{Inverse}(\hat{f})\); \
18 \(\hat{h} := \hat{g} \circ f^{\hat{-1}}\); \
19 \(pk := \mathsf{PolyToBytes}(\hat{h})\); \
20 \(sk := \mathsf{PolyToBytes}(\hat{f})\); \
21 **return** \((pk, sk)\);

**Algorithm 20:** NEV-PKE-OW.Enc_internal\((pk, M, \rho)\)

**Input :** the public key \(pk\), the message \(M\), the seed \(\rho\). \
**Output:** the ciphertext \(c\). \
1 \(\hat{h} := \mathsf{PolyFromBytes}(pk)\); \
2 \(r := \mathsf{SamplePoly}_{\chi_r}(\rho, 0)\); \
3 \(m := \mathsf{Pt2noise}(M, \eta, \rho, 1)\); \
4 \(\hat{r} := \mathsf{NTT}(r)\); \
5 \(\hat{m} := \mathsf{NTT}(m)\); \
6 \(\hat{v} := \hat{h} \circ \hat{r} + \hat{m}\); \
7 \(c := \mathsf{PolyToBytes}(\hat{v})\); \
8 **return** \(c\);

<!-- PDF page 37 -->

**Algorithm 21:** NEV-PKE-OW.Enc\((pk, M)\)

**Input :** the public key \(pk\), the message \(M\). \
**Output:** the ciphertext \(c\). \
1 \(\rho \xleftarrow{\$} \mathcal{B}^{\kappa/8}\); \
2 \(c := \text{NEV-PKE-OW.Enc\_internal}(pk, M, \rho)\); \
3 **return** \(c\);

**Algorithm 22:** NEV-PKE-OW.Dec\((sk, c)\)

**Input :** the ciphertext \(c\), the private key \(sk\). \
**Output:** the message \(M'\). \
1 \(\hat{f} := \mathsf{PolyFromBytes}(sk)\); \
2 \(\hat{v} := \mathsf{PolyFromBytes}(c)\); \
3 \(\hat{u} = \hat{f} \circ \hat{v}\); \
4 \(u = \mathsf{NTT}^{-1}(\hat{u})\); \
5 \(M' = \mathsf{Noise2Pt}(u)\); \
6 **return** \(M'\);

The NEV-KEM-OW.KeyGen algorithm of the NEV-KEM-OW scheme is the same as that of NEV-PKE-OW. The NEV-KEM-OW.Encap algorithm is shown in Algorithm 23. We also rewrite the NEV-KEM-OW.Decap algorithm in Algorithm 24, which is essentially identical to the NEV-PKE-OW.Dec algorithm.

**Algorithm 23:** NEV-KEM-OW.Encap\((pk)\)

**Input :** a public key \(pk\). \
**Output:** a ciphertext \(c\) and a key \(K\). \
1 \(\rho \xleftarrow{\$} \mathcal{B}^{\kappa/8}\); \
2 \(\hat{h} := \mathsf{PolyFromBytes}(pk)\); \
3 \(r \leftarrow \mathsf{SamplePoly}_{\chi_r}(\rho, 0)\); \
4 \(m \leftarrow \mathsf{SamplePoly}_{B_\eta}(\rho, 1)\); \
5 \(\hat{r} := \mathsf{NTT}(r)\); \
6 \(\hat{m} := \mathsf{NTT}(m)\); \
7 \(\hat{v} := \hat{h} \circ \hat{r} + \hat{m}\); \
8 \(c := \mathsf{PolyToBytes}(\hat{v})\); \
9 \(K \leftarrow \mathsf{Ext}(\bar{v}m \bmod 2)\); \
10 **return** \((c, K)\);

<!-- PDF page 38 -->

**Algorithm 24:** NEV-KEM-OW.Decap\((sk, c)\)

**Input :** a ciphertext \(c\), the secket key \(sk\). \
**Output:** a key \(K\). \
1 \(\hat{f} := \mathsf{PolyFromBytes}(sk)\); \
2 \(\hat{v} := \mathsf{PolyFromBytes}(c)\); \
3 \(\hat{u} = \hat{f} \circ \hat{v}\); \
4 \(u = \mathsf{NTT}^{-1}(\hat{u})\); \
5 \(K \leftarrow \mathsf{Noise2Pt}(u)\); \
6 **return** \(K\);

## 7 Performance Evaluation

We evaluate the performance of the NEV-AKE protocol on the following platform:

**Platform.** AMD Ryzen 9 7950X3D processor based on the Zen 4 microarchitecture. The CPU frequency was fixed at 4.20 GHz, with Core Performance Boost and Simultaneous Multithreading (SMT) disabled. All benchmarks were executed in a single-threaded configuration. The software environment consisted of Ubuntu 26.04 LTS and GCC 15.2.0. The implementations were compiled using the flags: `-O3 -march=native -fomit-frame-pointer`.

Table 4 reports the experimental results obtained on the AMD Ryzen 9 7950X3D platform, including both the portable reference implementation (REF, plain C) and the AVX2 implementation. The performance measured in CPU cycles is reported as the average over 30,000 runs of each function. In addition, we report the running time (in milliseconds instead of CPU cycles) of each algorithm of NEV-AKE in Table 5. We note that the KeyGen algorithm needs be run only once by each party. The total computation time of NEV-AKE is less than 0.5 ms for the reference implementation and 0.25 ms for the AVX2 implementation, at the highest 512-bit classical security level (and 256-bit quantum security level).

**Table 4:** The performance of NEV-AKE

| Protocol | REF (CPU cycles) / KeyGen | REF (CPU cycles) / Init | REF (CPU cycles) / \(\mathsf{Der}_{\mathsf{resp}}\) | REF (CPU cycles) / \(\mathsf{Der}_{\mathsf{init}}\) | AVX2 (CPU cycles) / KeyGen | AVX2 (CPU cycles) / Init | AVX2 (CPU cycles) / \(\mathsf{Der}_{\mathsf{resp}}\) | AVX2 (CPU cycles) / \(\mathsf{Der}_{\mathsf{init}}\) | Communication (Bytes) / initiator | Communication (Bytes) / responder | Communication (Bytes) / total |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| NEV-AKE-C1\(^*\) | 103,958 | 84,413 | 168,040 | 118,770 | 29,172 | 22,335 | 67,147 | 49,843 | 1,127 | 1,127 | 2,254 |
| NEV-AKE-C1 | 102,393 | 76,194 | 168,445 | 116,240 | 29,116 | 25,793 | 79,174 | 58,383 | 1,230 | 1,230 | 2,460 |
| NEV-AKE-R1 | 84,425 | 76,177 | 164,026 | 110,673 | 32,973 | 26,677 | 76,437 | 53,219 | 1,344 | 1,344 | 2,688 |
| NEV-AKE-C2\(^*\) | 145,637 | 136,901 | 337,690 | 246,436 | 42,629 | 34,940 | 138,284 | 111,443 | 2,253 | 2,253 | 4,506 |
| NEV-AKE-C2 | 145,665 | 142,173 | 342,878 | 246,265 | 42,573 | 40,589 | 159,479 | 127,136 | 2,458 | 2,458 | 4,916 |
| NEV-AKE-R2 | 157,824 | 141,253 | 324,003 | 233,321 | 49,052 | 39,606 | 148,047 | 117,492 | 2,688 | 2,688 | 5,376 |
| NEV-AKE-C3\(^*\) | 328,132 | 290,504 | 800,096 | 621,931 | 105,636 | 79,048 | 396,646 | 347,869 | 4,506 | 4,506 | 9,012 |
| NEV-AKE-C3 | 328,196 | 302,746 | 824,782 | 633,520 | 105,543 | 90,524 | 452,143 | 391,193 | 4,916 | 4,916 | 9,832 |
| NEV-AKE-R3 | 355,731 | 318,168 | 845,509 | 641,996 | 107,159 | 92,334 | 469,138 | 396,046 | 5,376 | 5,376 | 10,752 |

<!-- PDF page 39 -->

**Table 5:** The running time of NEV-AKE in milliseconds (ms)

| Protocol | REF (ms) / KeyGen | REF (ms) / Init | REF (ms) / \(\mathsf{Der}_{\mathsf{resp}}\) | REF (ms) / \(\mathsf{Der}_{\mathsf{init}}\) | AVX2 (ms) / KeyGen | AVX2 (ms) / Init | AVX2 (ms) / \(\mathsf{Der}_{\mathsf{resp}}\) | AVX2 (ms) / \(\mathsf{Der}_{\mathsf{init}}\) | Communication (Bytes) / initiator | Communication (Bytes) / responder | Communication (Bytes) / total |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| NEV-AKE-C1\(^*\) | 0.025 | 0.020 | 0.040 | 0.028 | 0.007 | 0.005 | 0.016 | 0.012 | 1,127 | 1,127 | 2,254 |
| NEV-AKE-C1 | 0.024 | 0.018 | 0.040 | 0.028 | 0.007 | 0.006 | 0.019 | 0.014 | 1,230 | 1,230 | 2,460 |
| NEV-AKE-R1 | 0.020 | 0.018 | 0.039 | 0.026 | 0.008 | 0.006 | 0.018 | 0.013 | 1,344 | 1,344 | 2,688 |
| NEV-AKE-C2\(^*\) | 0.035 | 0.033 | 0.081 | 0.059 | 0.010 | 0.008 | 0.033 | 0.027 | 2,253 | 2,253 | 4,506 |
| NEV-AKE-C2 | 0.035 | 0.034 | 0.082 | 0.059 | 0.010 | 0.010 | 0.038 | 0.030 | 2,458 | 2,458 | 4,916 |
| NEV-AKE-R2 | 0.038 | 0.034 | 0.077 | 0.056 | 0.012 | 0.009 | 0.035 | 0.028 | 2,688 | 2,688 | 5,376 |
| NEV-AKE-C3\(^*\) | 0.078 | 0.069 | 0.191 | 0.148 | 0.025 | 0.019 | 0.095 | 0.083 | 4,506 | 4,506 | 9,012 |
| NEV-AKE-C3 | 0.078 | 0.072 | 0.197 | 0.151 | 0.025 | 0.022 | 0.108 | 0.093 | 4,916 | 4,916 | 9,832 |
| NEV-AKE-R3 | 0.085 | 0.076 | 0.202 | 0.153 | 0.026 | 0.022 | 0.112 | 0.094 | 5,376 | 5,376 | 10,752 |

## 8 Provable Security

In this section, we first prove the key indistinguishability of the AKE generic construction GC-AKE in the \(\mathrm{CK}^+\) model. Here we view the hash functions \(\mathsf{H}_{\mathsf{init}}\), \(\mathsf{H}_{\mathsf{resp}}\), \(\mathsf{G}\), and \(\mathsf{H}\) used by GC-AKE as random oracles, and we give proofs of security under both the ROM and QROM. Then, we prove the OW-CPA security of NEV-PKE-OW and NEV-KEM-OW in the standard model. Since NEV-AKE is an instantiation of GC-AKE based on NEV-PKE-OW and NEV-KEM-OW, by combing their proofs in Sec. 8.4, we prove the key indistinguishability of NEV-AKE in the \(\mathrm{CK}^+\) model under both the ROM and QROM.

### 8.1 Security Proof of GC-AKE in the \(\mathrm{CK}^+\) model under the ROM

**Theorem 2.** Let \(\varPi_{\mathrm{PKE}}\) be a \(\delta_{\mathrm{P}}\)-correct PKE scheme, and \(\varPi_{\mathrm{KEM}}\) be a \(\delta_{\mathrm{K}}\)-correct KEM scheme. Let \(\mathcal{A}\) be a key indistinguishability adversary against GC-AKE with \(\varPi_{\mathrm{PKE}}\) and \(\varPi_{\mathrm{KEM}}\) in the \(CK^+\) model, controlling \(N\) users and establishing at most \(S\) sessions. Assume that during the running of \(\mathcal{A}\), the random oracles \(\mathsf{H}_{\mathsf{init}}\), \(\mathsf{H}_{\mathsf{resp}}\), \(\mathsf{G}\), and \(\mathsf{H}\) are queried at most \(q_{\mathsf{I}}\), \(q_{\mathsf{R}}\), \(q_{\mathsf{G}}\), and \(q_{\mathsf{H}}\) times, respectively, including queries issued by \(\mathcal{A}\) as well as queries issued by other oracles. Then, we can construct an OW-CPA adversary \(\mathcal{B}_{\mathrm{P}}\) against \(\varPi_{\mathrm{PKE}}\) and an OW-CPA adversary \(\mathcal{B}_{\mathrm{K}}\) against \(\varPi_{\mathrm{KEM}}\) such that

\[
\begin{aligned}
\mathrm{Adv}_{\mathsf{GC\text{-}AKE}}^{\text{KI-CK}^+}(\mathcal{A}) \le{}& 2S(SN + 2) \cdot \gamma(\varPi_{\mathrm{PKE}}.\mathsf{Enc}) + 4S^3N^2 \cdot \gamma(\varPi_{\mathrm{KEM}}.\mathsf{KeyGen}) \\
& + 2S^3N^2 \cdot \gamma(\varPi_{\mathrm{KEM}}.\mathsf{Encap}) + 4S^2N^2 \cdot \delta_{\mathrm{K}} + 12S^2N^2(q_{\mathsf{G}} + 1) \cdot \delta_{\mathrm{P}} \\
& + \frac{6S^2N^2(q_{\mathsf{R}} + q_{\mathsf{I}})}{\lvert\mathcal{M}\rvert} + 2S^2N^2q_{\mathsf{H}} \cdot \mathrm{Adv}_{\varPi_{\mathrm{KEM}}}^{\text{OW-CPA}}(\mathcal{B}_{\mathrm{K}}) \\
& + 18S^2N^2(q_{\mathsf{G}} + 2q_{\mathsf{H}} + q_{\mathsf{I}} + q_{\mathsf{R}}) \cdot \mathrm{Adv}_{\varPi_{\mathrm{PKE}}}^{\text{OW-CPA}}(\mathcal{B}_{\mathrm{P}}).
\end{aligned}
\]

Here \(\gamma(\varPi_{\mathrm{PKE}}.\mathsf{Enc})\), \(\gamma(\varPi_{\mathrm{KEM}}.\mathsf{KeyGen})\), and \(\gamma(\varPi_{\mathrm{KEM}}.\mathsf{Encap})\) are defined in Definition 1, 5. The running times of \(\mathcal{B}_{\mathrm{P}}\) and \(\mathcal{B}_{\mathrm{K}}\) are roughly the same as those of \(\mathcal{A}\).

<!-- PDF page 40 -->

*Proof.* In the security game \(\mathsf{KeyIND}_{\varPi_{\mathrm{AKE}}}^{\mathcal{A},b}\) (Fig. 4) of the \(\mathrm{CK}^+\) model, the adversary \(\mathcal{A}\) can control the inputs of oracles \(\mathsf{INIT}\) and \(\mathsf{DER}_{\mathsf{resp}}\), but cannot manipulate their internal computations. Hence, \(\mathcal{A}\) is unable to directly control the outputs of \(\mathsf{INIT}\) and \(\mathsf{DER}_{\mathsf{resp}}\). This fact indicates that if the test session \(\mathsf{sID}^*\) has a matching session (i.e., \(\mathfrak{M}(\mathsf{sID}^*) \ne \varnothing\)), \(\mathsf{sID}^*\) must be executed by honestly running the AKE protocol \(\varPi_{\mathrm{AKE}}\). On the contrary, if no matching session exists for \(\mathsf{sID}^*\), \(\mathcal{A}\) must have tampered with this test session. That is, at least one of the messages \(M\) and \(M'\) handled by \(\mathsf{sID}^*\) is constructed by \(\mathcal{A}\) itself. Based on this observation, we decompose \(\mathcal{A}\)'s advantage according to whether the test session \(\mathsf{sID}^*\) is tampered with, as detailed below.

\[
\begin{align}
\mathrm{Adv}_{\mathsf{GC\text{-}AKE}}^{\text{KI-CK}^+}(\mathcal{A}) &= \left\lvert \Pr\left[1 \leftarrow \mathsf{KeyIND}_{\varPi_{\mathrm{AKE}}}^{\mathcal{A},0}\right] - \Pr\left[1 \leftarrow \mathsf{KeyIND}_{\varPi_{\mathrm{AKE}}}^{\mathcal{A},1}\right]\right\rvert \notag \\
&= \left\lvert\begin{aligned}&\Pr\left[1 \leftarrow \mathsf{KeyIND}_{\varPi_{\mathrm{AKE}}}^{\mathcal{A},0} \wedge \mathfrak{M}(\mathsf{sID}^*) \ne \varnothing\right] \\ &-\Pr\left[1 \leftarrow \mathsf{KeyIND}_{\varPi_{\mathrm{AKE}}}^{\mathcal{A},1} \wedge \mathfrak{M}(\mathsf{sID}^*) \ne \varnothing\right]\end{aligned}\right\rvert \tag{7} \\
&\quad + \left\lvert\begin{aligned}&\Pr\left[1 \leftarrow \mathsf{KeyIND}_{\varPi_{\mathrm{AKE}}}^{\mathcal{A},0} \wedge \mathfrak{M}(\mathsf{sID}^*) = \varnothing\right] \\ &-\Pr\left[1 \leftarrow \mathsf{KeyIND}_{\varPi_{\mathrm{AKE}}}^{\mathcal{A},1} \wedge \mathfrak{M}(\mathsf{sID}^*) = \varnothing\right]\end{aligned}\right\rvert . \tag{8}
\end{align}
\]

Since \(\mathsf{KeyIND}_{\varPi_{\mathrm{AKE}}}^{\mathcal{A},b}\) only outputs 1 when \(\mathsf{sID}^*\) is fresh (Definition 11), and a fresh \(\mathsf{sID}^*\) with \(\mathfrak{M}(\mathsf{sID}^*) \ne \varnothing\) means that the adversary \(\mathcal{A}\) does not obtain both the long-term secret key of the initiator for \(\mathsf{sID}^*\) and the internal state of \(\mathsf{sID}^*\). Thus, by defining events

\(sk\): \(\mathcal{A}\) has obtained the long-term secret key \(sk_i\) of the initiator of \(\mathsf{sID}^*\), \
\(\mathsf{st}\): \(\mathcal{A}\) has obtained the internal state \(\mathsf{st}[\mathsf{sID}^*]\) of \(\mathsf{sID}^*\),

we can further decompose Eq. (7) as follows:

\[
\begin{align}
\text{Eq. (7)} &= \left\lvert\begin{aligned}&\Pr\left[1 \leftarrow \mathsf{KeyIND}_{\varPi_{\mathrm{AKE}}}^{\mathcal{A},0} \wedge \mathfrak{M}(\mathsf{sID}^*) \ne \varnothing \wedge \neg(sk \wedge \mathsf{st})\right] \\ &-\Pr\left[1 \leftarrow \mathsf{KeyIND}_{\varPi_{\mathrm{AKE}}}^{\mathcal{A},1} \wedge \mathfrak{M}(\mathsf{sID}^*) \ne \varnothing \wedge \neg(sk \wedge \mathsf{st})\right]\end{aligned}\right\rvert \notag \\
&\le \left\lvert\begin{aligned}&\Pr\left[1 \leftarrow \mathsf{KeyIND}_{\varPi_{\mathrm{AKE}}}^{\mathcal{A},0} \wedge \mathfrak{M}(\mathsf{sID}^*) \ne \varnothing \wedge \neg\mathsf{st}\right] \\ &-\Pr\left[1 \leftarrow \mathsf{KeyIND}_{\varPi_{\mathrm{AKE}}}^{\mathcal{A},1} \wedge \mathfrak{M}(\mathsf{sID}^*) \ne \varnothing \wedge \neg\mathsf{st}\right]\end{aligned}\right\rvert \tag{\textbf{Case 1}} \\
&\quad + \left\lvert\begin{aligned}&\Pr\left[1 \leftarrow \mathsf{KeyIND}_{\varPi_{\mathrm{AKE}}}^{\mathcal{A},0} \wedge \mathfrak{M}(\mathsf{sID}^*) \ne \varnothing \wedge \neg sk \wedge \mathsf{st}\right] \\ &-\Pr\left[1 \leftarrow \mathsf{KeyIND}_{\varPi_{\mathrm{AKE}}}^{\mathcal{A},1} \wedge \mathfrak{M}(\mathsf{sID}^*) \ne \varnothing \wedge \neg sk \wedge \mathsf{st}\right]\end{aligned}\right\rvert . \tag{\textbf{Case 2}}
\end{align}
\]

As for the Eq. (8), we can decompose it with respect to the role of \(\mathsf{sID}^*\):

\[
\begin{align}
\text{Eq. (8)} \quad & \tag{9} \\
&\le \left\lvert\begin{aligned}&\Pr\left[1 \leftarrow \mathsf{KeyIND}_{\varPi_{\mathrm{AKE}}}^{\mathcal{A},0} \wedge \mathfrak{M}(\mathsf{sID}^*) = \varnothing \wedge \mathsf{role}[\mathsf{sID}^*] = \text{initiator}\right] \\ &-\Pr\left[1 \leftarrow \mathsf{KeyIND}_{\varPi_{\mathrm{AKE}}}^{\mathcal{A},1} \wedge \mathfrak{M}(\mathsf{sID}^*) = \varnothing \wedge \mathsf{role}[\mathsf{sID}^*] = \text{initiator}\right]\end{aligned}\right\rvert \tag{\textbf{Case 3}} \\
&\quad + \left\lvert\begin{aligned}&\Pr\left[1 \leftarrow \mathsf{KeyIND}_{\varPi_{\mathrm{AKE}}}^{\mathcal{A},0} \wedge \mathfrak{M}(\mathsf{sID}^*) = \varnothing \wedge \mathsf{role}[\mathsf{sID}^*] = \text{responder}\right] \\ &-\Pr\left[1 \leftarrow \mathsf{KeyIND}_{\varPi_{\mathrm{AKE}}}^{\mathcal{A},1} \wedge \mathfrak{M}(\mathsf{sID}^*) = \varnothing \wedge \mathsf{role}[\mathsf{sID}^*] = \text{responder}\right]\end{aligned}\right\rvert . \tag{\textbf{Case 4}}
\end{align}
\]

<!-- PDF page 41 -->

The above equations indicate that if we derive upper bounds for Case 1 to Case 4 respectively, we can directly combine these bounds to obtain the upper bound for \(\mathrm{Adv}^{\text{KI-CK}^+}_{\Pi_{\mathrm{AKE}}}(\mathcal{A})\). Hence, our subsequent strategy is to derive upper bounds for Case 1 to Case 4 based on the OW-CPA security of \(\Pi_{\mathrm{PKE}}\) and \(\Pi_{\mathrm{KEM}}\), which correspond following Lemma 4 to Lemma 7.

**Lemma 4.** For Case 1, where the adversary \(\mathcal{A}\) cannot obtain the internal state \(\mathsf{st}[\mathsf{sID}^*]\), we have Case 1\(\le 2S \cdot \gamma(\Pi_{\mathrm{PKE}}.\mathsf{Enc}) + 4S^2N^2 \cdot \delta_{\mathrm{P}} + 2S^2N^2 \cdot \delta_{\mathrm{K}} + 2S^2N^2 q_{\mathsf{H}} \cdot \mathrm{Adv}^{\text{OW-CPA}}_{\Pi_{\mathrm{KEM}}}(\mathcal{B}_{\mathrm{K}})\). Here \(\mathcal{B}_{\mathrm{K}}\) has roughly the same running time as \(\mathcal{A}\).

*Proof (sketch).* Since the internal state \(\mathsf{st}[\mathsf{sID}^*]\) contains the ephemeral secret key \(\widetilde{sk}\) generated by the initiator, in Case 1 this secret key remains hidden from the adversary \(\mathcal{A}\) even if \(\mathcal{A}\) is allowed to query oracles \(\mathsf{REVEAL}\), \(\mathsf{REV\text{-}STATE}\), \(\mathsf{CORRUPT}\). This implies we can equivalently replace the ciphertext \(\widetilde{c}\) within \(M'\) processed by the test session with the challenge ciphertext \(c^*\) provided by the OW-CPA challenger of \(\Pi_{\mathrm{KEM}}\), and replace the \(\widetilde{K'}\) used to generated \(K'_{i,j}\) by the key \(K^*\) encapsulated by \(c^*\)<sup>11</sup>. At this point, when \(b = 0\), the oracle \(\mathsf{TEST}\) in game \(\mathsf{KeyIND}^{\mathcal{A},b}_{\Pi_{\mathrm{AKE}}}\) returns the key \(K'_{i,j} = \mathsf{H}(m'_i, m_j, K^*, i, j, M, M')\) produced by the test session; when \(b = 1\), the oracle \(\mathsf{TEST}\) outputs a uniformly random value of \(\mathcal{K}\). Hence, by simulating \(\mathsf{H}\) on-the-fly, we can construct an OW-CPA adversary \(\mathcal{B}_{\mathrm{K}}\) and convert \(\mathcal{A}\)'s distinguishing advantage into \(\mathcal{B}_{\mathrm{K}}\)'s guessing advantage, thus completing the proof. Specifically, \(\mathcal{B}_{\mathrm{K}}\) invokes \(\mathcal{A}\), simulates the environment required by it, uses list \(\mathsf{L}_{\mathsf{H}}\) to simulate \(\mathsf{H}\) on-the-fly, and finally uniformly samples an element from \(\mathsf{L}_{\mathsf{H}}\) to form its guess for \(K^*\). The full proof is given in Appendix A.1. \(\square\)

**Lemma 5.** For Case 2, where the adversary \(\mathcal{A}\) cannot obtain the long-term secret key of the initiator for \(\mathsf{sID}^*\), we have

\[
\begin{aligned}
\textbf{Case 2} \le{} & 2S \cdot \gamma(\Pi_{\mathrm{PKE}}.\mathsf{Enc}) + 2S^3N^2 \cdot \left(\gamma(\Pi_{\mathrm{KEM}}.\mathsf{KeyGen}) + \gamma(\Pi_{\mathrm{KEM}}.\mathsf{Encap})\right) \\
& + 4S^2N^2(q_{\mathsf{G}} + 1) \cdot \delta_{\mathrm{P}} + 2S^2N^2 \cdot \delta_{\mathrm{K}} + \frac{2S^2N^2(q_{\mathsf{R}} + q_{\mathsf{I}})}{\lvert\mathcal{M}\rvert} \\
& + 2S^2N^2(q_{\mathsf{G}} + q_{\mathsf{H}}) \cdot \mathrm{Adv}^{\text{OW-CPA}}_{\Pi_{\mathrm{PKE}}}(\mathcal{B}).
\end{aligned}
\]

Here \(\mathcal{B}\) has roughly the same running time as \(\mathcal{A}\).

*Proof (sketch).* The proof of this lemma is similar to that of Lemma 4. The key difference is that in this proof the long-term secret key \(sk_{i^*}\) belonging to the initiator of \(\mathsf{sID}^*\) is hidden from the adversary \(\mathcal{A}\). Hence, we need to replace the \(c_{i^*}\) inside \(M'\) with the challenge ciphertext \(c^*\) provided by the OW-CPA challenger of \(\Pi_{\mathrm{PKE}}\). We point out that, unlike an ephemeral secret key \(\widetilde{sk}\) which is only used for a single session, a long-term secret key \(sk_{i^*}\) can be used to create sessions outside the test session. To simulate these additional sessions, the reduction algorithm \(\mathcal{B}\) in this proof has to simulate the \(sk_{i^*}\)-based decryption operations in those sessions while only possessing the corresponding public key \(pk_{i^*}\). Nevertheless, our scheme derandomizes the encryption of \(m_{i^*}\), performs a re-encryption check when

<sup>11</sup> Here we implicity require the decapsulation of \(c^*\) to be correct, i.e., \(\Pi_{\mathrm{KEM}}.\mathsf{Decap}(c^*) = K^*\), which holds up to an error term \(\delta_{\mathrm{K}}\).

<!-- PDF page 42 -->

decrypting \(c_{i^*}\), and uses an implicit-rejection method to generate the session key whenever decryption fails. We can thus apply the domain-separation technique [43,38] similarly to simulate all decryption operations using only \(pk_{i^*}\). The full proof of this lemma is given in Appendix A.2. \(\square\)

**Lemma 6.** For Case 3, where \(\mathfrak{M}(\mathsf{sID}^*) = \emptyset\) and \(\mathsf{role}[\mathsf{sID}^*] = \mathsf{initiator}\), we have

\[
\begin{aligned}
\textbf{Case 3} \le{} & 2S^2N \cdot \gamma(\Pi_{\mathrm{KEM}}.\mathsf{KeyGen}) + \frac{2SN(q_{\mathsf{R}} + q_{\mathsf{I}})}{\lvert\mathcal{M}\rvert} \\
& + 4SN(q_{\mathsf{G}} + 1) \cdot \delta_{\mathrm{P}} + 8SN(q_{\mathsf{G}} + 2q_{\mathsf{H}} + q_{\mathsf{I}}) \cdot \mathrm{Adv}^{\text{OW-CPA}}_{\Pi_{\mathrm{PKE}}}(\mathcal{B}).
\end{aligned}
\]

Here \(\mathcal{B}\) has roughly the same running time as \(\mathcal{A}\).

*Proof (sketch).* Denote \(j^*\) as the index of the test session \(\mathsf{sID}^*\)'s peer. Then, by Definition 11, the event that \(\mathfrak{M}(\mathsf{sID}^*) = \emptyset\), \(\mathsf{role}[\mathsf{sID}^*] = \mathsf{initiator}\), and \(\mathsf{sID}^*\) is fresh implies that the adversary \(\mathcal{A}\) never queries \(\mathsf{CORRUPT}\) with \(j^*\) to get the long-term secret key \(sk_{j^*}\) and never obtains the value \(m_{j^*}\) stored in the internal state \(\mathsf{st}[\mathsf{sID}^*]\). Hence, in Case 3, the value \(m_{j^*}\) used to generate \(K'_{i,j} = \mathsf{H}(m'_i, m_{j^*}, \widetilde{K'}, i, j, M, M')\) remains hidden from the adversary \(\mathcal{A}\). Now, similar to the proof of Lemma 5, we can prove this lemma by using the domain-separation technique [43,38]. The full proof is given in Appendix A.3. \(\square\)

**Lemma 7.** For Case 4, where \(\mathfrak{M}(\mathsf{sID}^*) = \emptyset\) and \(\mathsf{role}[\mathsf{sID}^*] = \mathsf{responder}\), we have

\[
\begin{aligned}
\textbf{Case 4} \le{} & 2S^2N \cdot \gamma(\Pi_{\mathrm{PKE}}.\mathsf{Enc}) + \frac{2SN(q_{\mathsf{R}} + q_{\mathsf{I}})}{\lvert\mathcal{M}\rvert} \\
& + 4SN(q_{\mathsf{G}} + 1) \cdot \delta_{\mathrm{P}} + 8SN(q_{\mathsf{G}} + q_{\mathsf{H}} + q_{\mathsf{R}}) \cdot \mathrm{Adv}^{\text{OW-CPA}}_{\Pi_{\mathrm{PKE}}}(\mathcal{B}).
\end{aligned}
\]

Here \(\mathcal{B}\) has roughly the same running time as \(\mathcal{A}\).

*Proof (sketch).* The proof of this lemma is similar to that of Lemma 6. The key difference is that in this proof the long-term secret key \(sk_{i^*}\) belonging to the peer of \(\mathsf{sID}^*\) is hidden from the adversary \(\mathcal{A}\). Hence, we need to replace the \(c_{i^*}\) inside \(M'\) with the challenge ciphertext \(c^*\) provided by the OW-CPA challenger of \(\Pi_{\mathrm{PKE}}\). The full proof of this lemma is given in Appendix A.4. \(\square\)

At this point, by combining Lemma 4, Lemma 5, Lemma 6, Lemma 7, and folding the OW-CPA adversaries against \(\Pi_{\mathrm{PKE}}\) into one adversary \(\mathcal{B}_{\mathrm{P}}\), we obtain

\[
\begin{aligned}
\mathrm{Adv}^{\text{KI-CK}^+}_{\mathsf{GC\text{-}AKE}}(\mathcal{A}) \le{} & 2S(SN + 2) \cdot \gamma(\Pi_{\mathrm{PKE}}.\mathsf{Enc}) + 4S^3N^2 \cdot \gamma(\Pi_{\mathrm{KEM}}.\mathsf{KeyGen}) \\
& + 2S^3N^2 \cdot \gamma(\Pi_{\mathrm{KEM}}.\mathsf{Encap}) + 4S^2N^2 \cdot \delta_{\mathrm{K}} + 12S^2N^2(q_{\mathsf{G}} + 1) \cdot \delta_{\mathrm{P}} \\
& + \frac{6S^2N^2(q_{\mathsf{R}} + q_{\mathsf{I}})}{\lvert\mathcal{M}\rvert} + 2S^2N^2 q_{\mathsf{H}} \cdot \mathrm{Adv}^{\text{OW-CPA}}_{\Pi_{\mathrm{KEM}}}(\mathcal{B}_{\mathrm{K}}) \\
& + 18S^2N^2(q_{\mathsf{G}} + 2q_{\mathsf{H}} + q_{\mathsf{I}} + q_{\mathsf{R}}) \cdot \mathrm{Adv}^{\text{OW-CPA}}_{\Pi_{\mathrm{PKE}}}(\mathcal{B}_{\mathrm{P}}).
\end{aligned}
\]

This completes the proof of Theorem 2. \(\square\)

<!-- PDF page 43 -->

### 8.2 Security Proof of GC-AKE in the CK+ model under the QROM

In this section, we prove the QROM version of Theorem 2, in which the adversary \(\mathcal{A}\) has quantum access to the random oracles. Our proof strategy is identical to that of Theorem 2: we partition \(\mathcal{A}\) into four cases based on the set \(\mathfrak{M}(\mathsf{sID}^*)\), and then derive an upper bound on \(\mathcal{A}\)'s advantage for each case. In fact, the key point here is how to respectively establish the QROM versions of Lemma 4, Lemma 5, Lemma 6, and Lemma 7.

**Theorem 3.** Let \(\Pi_{\mathrm{PKE}}\) be a \(\delta_{\mathrm{P}}\)-correct PKE scheme, and \(\Pi_{\mathrm{KEM}}\) be a \(\delta_{\mathrm{K}}\)-correct KEM scheme. Let \(\mathcal{A}\) be a key indistinguishability adversary against GC-AKE with \(\Pi_{\mathrm{PKE}}\) and \(\Pi_{\mathrm{KEM}}\) in the CK+ model, controlling \(N\) users and establishing at most \(S\) sessions. Assume that during the running of \(\mathcal{A}\), the random oracles \(\mathsf{H}_{\mathsf{init}}\), \(\mathsf{H}_{\mathsf{resp}}\), \(\mathsf{G}\), and \(\mathsf{H}\) are queried at most \(q_{\mathsf{I}}\), \(q_{\mathsf{R}}\), \(q_{\mathsf{G}}\), and \(q_{\mathsf{H}}\) times, respectively, including quantum queries issued by \(\mathcal{A}\) as well as classical queries issued by other oracles. Then, we can construct an OW-CPA adversary \(\mathcal{B}_{\mathrm{P}}\) against \(\Pi_{\mathrm{PKE}}\) and an OW-CPA adversary \(\mathcal{B}_{\mathrm{K}}\) against \(\Pi_{\mathrm{KEM}}\) such that

\[
\begin{aligned}
\mathrm{Adv}^{\text{KI-CK}^+}_{\mathsf{GC\text{-}AKE}}(\mathcal{A}) \le{} & 2S(SN + 2) \cdot \gamma(\Pi_{\mathrm{PKE}}.\mathsf{Enc}) + 4S^3N^2 \cdot \gamma(\Pi_{\mathrm{KEM}}.\mathsf{KeyGen}) \\
& + 2S^3N^2 \cdot \gamma(\Pi_{\mathrm{KEM}}.\mathsf{Encap}) + 4S^2N^2 \cdot \delta_{\mathrm{K}} + 96S^2N^2(q_{\mathsf{G}} + 3) \cdot \delta_{\mathrm{P}} \\
& + \frac{8S^2N^2(q_{\mathsf{R}} + q_{\mathsf{I}})}{\sqrt{\lvert\mathcal{M}\rvert}} + 8S^2N^2(q_{\mathsf{H}} + 1) \cdot \sqrt{\mathrm{Adv}^{\text{OW-CPA}}_{\Pi_{\mathrm{KEM}}}(\mathcal{B}_{\mathrm{K}})} \\
& + 52S^2N^2(q_{\mathsf{G}} + 2q_{\mathsf{H}} + q_{\mathsf{I}} + q_{\mathsf{R}} + 1)^{1.5} \cdot \sqrt{\mathrm{Adv}^{\text{OW-CPA}}_{\Pi_{\mathrm{PKE}}}(\mathcal{B}_{\mathrm{P}})}.
\end{aligned}
\]

Here \(\gamma(\Pi_{\mathrm{PKE}}.\mathsf{Enc})\), \(\gamma(\Pi_{\mathrm{KEM}}.\mathsf{KeyGen})\), and \(\gamma(\Pi_{\mathrm{KEM}}.\mathsf{Encap})\) are defined in Definition 1, 5. The running times of \(\mathcal{B}_{\mathrm{P}}\) and \(\mathcal{B}_{\mathrm{K}}\) are roughly the same as those of \(\mathcal{A}\).

*Proof.* The full proof of this theorem is given in Appendix A.5. \(\square\)

### 8.3 Security Proof of NEV-PKE-OW and NEV-KEM-OW

Below, we prove the OW-CPA security of the NEV-PKE-OW scheme and the NEV-KEM-OW scheme in the standard model.

**Theorem 4.** Let \(n, q, k, \eta \in \mathbb{Z}\) and \(v = 1 - x^{n/k}\), \(\bar{v} = (1 + x^{n/k} + \cdots + x^{(k-1)n/k}) \in R_q\) be defined as above. Let \(\chi_f, \chi_g, \chi_r\) be three probability distributions over \(R_q\). Let \(\mathcal{A}\) be an OW-CPA adversary against the NEV-PKE-OW scheme. Then, we can construct two new adversaries \(\mathcal{B}_1\) and \(\mathcal{B}_2\) such that

\[
\mathrm{Adv}^{\text{OW-CPA}}_{\mathsf{NEV\text{-}PKE\text{-}OW}}(\mathcal{A}) = \mathrm{Adv}^{\text{DNTRU}}_{n,q,\chi_f,\chi_g,v}(\mathcal{B}_1) + \mathrm{Adv}^{\text{sspRLWE}}_{n,q,\chi_r,B_\eta,\bar{v}}(\mathcal{B}_2).
\]

The running times of \(\mathcal{B}_1\) and \(\mathcal{B}_2\) are roughly the same as those of \(\mathcal{A}\).

*Proof.* We introduce a sequence of games as shown in Fig. 7 to prove this theorem. **Game \(\mathbf{G_0}\):** This game is the OW-CPA security game of NEV-PKE-OW with the adversary \(\mathcal{A}\). Obviously, we have

\[
\mathrm{Adv}^{\text{OW-CPA}}_{\mathsf{NEV\text{-}PKE\text{-}OW}}(\mathcal{A}) = \Pr\left[1 \leftarrow \mathbf{G_0}\right]. \tag{10}
\]

<!-- PDF page 44 -->

**Game \(\mathbf{G_0}\)**

1. \(f' \leftarrow \chi_f, g \leftarrow \chi_g\) \
&emsp;\(f = f' + v^{-1} \in R_q^*\) \
&emsp;\(g \in R_q^*\) \
&emsp;\((pk, sk) = (h = g/f, f)\) \
2. \(M^* \leftarrow \{0,1\}^{n/k}\) \
&emsp;\(r_1^* \leftarrow \{0,1\}^n, r_2^* \leftarrow \chi_r\) \
&emsp;\(m^* \leftarrow \mathsf{Pt2noise}(M^*, \eta, r_1)\) \
&emsp;\(c^* = hr_2^* + m^*\) \
3. \(M' \leftarrow \mathcal{A}(pk, c^*)\) \
4. **return** \(\llbracket M' = M^* \rrbracket\)

**Game \(\mathbf{G_1}\)**

1. \(f' \leftarrow \chi_f, g \leftarrow \chi_g\) \
&emsp;\(f = vf' + 1 \in R_q^*\) \
&emsp;\(g \in R_q^*\) \
&emsp;\((pk, sk) = (h = vg/f, f)\) \
2. \(M^* \leftarrow \{0,1\}^{n/k}\) \
&emsp;\(r_1^* \leftarrow \{0,1\}^n, r_2^* \leftarrow \chi_r\) \
&emsp;\(m^* \leftarrow \mathsf{Pt2noise}(M^*, \eta, r_1)\) \
&emsp;\(c^* = hr_2^* + m^*\) \
3. \(M' \leftarrow \mathcal{A}(pk, c^*)\) \
4. **return** \(\llbracket M' = M^* \rrbracket\)

**Game \(\mathbf{G_2}\)**

1. \(f' \leftarrow \chi_f, g \leftarrow \chi_g, u \leftarrow R_q^*\) \
&emsp;\(f = vf' + 1 \in R_q^*\) \
&emsp;\(g \in R_q^*\) \
&emsp;\((pk, sk) = (h = u, f)\) \
2. \(M^* \leftarrow \{0,1\}^{n/k}\) \
&emsp;\(r_1^* \leftarrow \{0,1\}^n, r_2^* \leftarrow \chi_r\) \
&emsp;\(m^* \leftarrow \mathsf{Pt2noise}(M^*, \eta, r_1)\) \
&emsp;\(c^* = hr_2^* + m^*\) \
3. \(M' \leftarrow \mathcal{A}(pk, c^*)\) \
4. **return** \(\llbracket M' = M^* \rrbracket\)

**Game \(\mathbf{G_3}\)**

1. \(f' \leftarrow \chi_f, g \leftarrow \chi_g, u \leftarrow R_q^*\) \
&emsp;\(f = vf' + 1 \in R_q^*\) \
&emsp;\(g \in R_q^*\) \
&emsp;\((pk, sk) = (h = u, f)\) \
2. \(m^* \leftarrow B_\eta\) \
&emsp;\(r_2^* \leftarrow \chi_r\) \
&emsp;\(M^* \leftarrow \mathsf{Ext}(\bar{v}m^* \bmod 2)\) \
&emsp;\(c^* = hr_2^* + m^*\) \
3. \(M' \leftarrow \mathcal{A}(pk, c^*)\) \
4. **return** \(\llbracket M' = M^* \rrbracket\)

**Fig. 7:** Games \(\mathbf{G_0}\) to \(\mathbf{G_3}\) in the proof of Theorem 4.

> **[Figure description]** One framed box with four side-by-side columns titled \(\mathbf{G_0}\), \(\mathbf{G_1}\), \(\mathbf{G_2}\), \(\mathbf{G_3}\) ("Game" in bold, each title underlined). Each column is the pseudocode of the corresponding game, transcribed line by line above (steps 1 to 4, including the continuation lines under steps 1 and 2). Gray shading marks the changes; the shaded parts are exactly:
>
> | Game | Shaded parts |
> | --- | --- |
> | \(\mathbf{G_0}\) | none |
> | \(\mathbf{G_1}\) | step 1 line \(f = vf' + 1 \in R_q^*\); in the key line \(h = vg/f\) (inside \((pk, sk) = (h = vg/f, f)\)) |
> | \(\mathbf{G_2}\) | step 1: \(u \leftarrow R_q^*\) (in the first line); the line \(f = vf' + 1 \in R_q^*\); in the key line \(h = u\) (inside \((pk, sk) = (h = u, f)\)) |
> | \(\mathbf{G_3}\) | step 1: \(u \leftarrow R_q^*\); the line \(f = vf' + 1 \in R_q^*\); in the key line \(h = u\); step 2: \(m^* \leftarrow B_\eta\) and \(M^* \leftarrow \mathsf{Ext}(\bar{v}m^* \bmod 2)\) |
>
> In \(\mathbf{G_0}\), \(\mathbf{G_1}\), \(\mathbf{G_2}\) step 2 samples \(M^*\), \(r_1^*\), \(r_2^*\) and computes \(m^* \leftarrow \mathsf{Pt2noise}(M^*, \eta, r_1)\), \(c^* = hr_2^* + m^*\); in \(\mathbf{G_3}\) step 2 is \(m^* \leftarrow B_\eta\), \(r_2^* \leftarrow \chi_r\), \(M^* \leftarrow \mathsf{Ext}(\bar{v}m^* \bmod 2)\), \(c^* = hr_2^* + m^*\). Steps 3 and 4 (\(M' \leftarrow \mathcal{A}(pk, c^*)\); **return** \(\llbracket M' = M^* \rrbracket\)) are identical in all four games.

**Game \(\mathbf{G_1}\):** This game is the same as game \(\mathbf{G_0}\), except that \(f\) is computed as \(vf' + 1\) and \(h\) is computed as \(vg/f\). Since \(v \in R_q^*\) and the adversary \(\mathcal{A}\) only gets \(pk(= h)\), this is only a conceptual change, and thus

\[
\Pr\left[1 \leftarrow \mathbf{G_0}\right] = \Pr\left[1 \leftarrow \mathbf{G_1}\right]. \tag{11}
\]

**Game \(\mathbf{G_2}\):** This game is the same as game \(\mathbf{G_1}\), except that the public key \(pk\) is replaced with a uniformly random value over \(R_q^*\).

Let \(\mathcal{B}_1\) be a new adversary against the \(\mathrm{DNTRU}_{n,q,\chi_f,\chi_g,v}\) assumption, which is defined as follows: after getting the instance \(h'\) (\(g/f\) or a uniformly random value over \(R_q^*\)), \(\mathcal{B}_1\) runs game \(\mathbf{G_1}\) from the second step, replaces the public key \(pk\) with \(vh'\), and finally outputs \(\llbracket M' = M^* \rrbracket\). Obviously, \(\mathcal{B}_1\) runs game \(\mathbf{G_1}\) when \(h' = g/f\), and runs game \(\mathbf{G_2}\) when \(h'\) is a uniformly random value over \(R_q^*\). The running time of \(\mathcal{B}_1\) is about that of \(\mathcal{A}\) and

\[
\left\lvert\Pr\left[1 \leftarrow \mathbf{G_1}\right] - \Pr\left[1 \leftarrow \mathbf{G_2}\right]\right\rvert = \mathrm{Adv}^{\text{DNTRU}}_{n,q,\chi_f,\chi_g,v}(\mathcal{B}_1). \tag{12}
\]

**Game \(\mathbf{G_3}\):** This game is the same as game \(\mathbf{G_2}\), except that the \(m^*\) is first sampled according to \(B_\eta\) and then \(M^*\) is computed as \(\mathsf{Ext}(\bar{v}m^* \bmod 2)\). Here \(\mathsf{Ext} : R_2 \to \{0,1\}^{n/k}\) is a function that returns the first \(n/k\) coefficients of its input.

According to Lemma 3, the \((m^*, M^*)\) of game \(\mathbf{G_2}\) has the same distribution as that of game \(\mathbf{G_3}\), and hence we have

\[
\Pr\left[1 \leftarrow \mathbf{G_2}\right] = \Pr\left[1 \leftarrow \mathbf{G_3}\right]. \tag{13}
\]

Note that the element \(\bar{v}\) we employ satisfies that \(\bar{v}m^* \bmod 2\) is essentially a polynomial with coefficients consisting of \(k\) copies of \(\mathsf{Ext}(\bar{v}m^* \bmod 2)\). Hence we can directly derive \(\bar{v}m^* \bmod 2\) after getting \(\mathsf{Ext}(\bar{v}m^* \bmod 2)\). At this point, we define a new adversary \(\mathcal{B}_2\) against the \(\mathrm{sspRLWE}_{n,q,\chi_r,B_\eta,\bar{v}}\) assumption as follows: after getting the instance \((h, hr_2^* + m^*)\), \(\mathcal{B}_2\) runs game \(\mathbf{G_3}\) from the third step, and generates it guess for \(\bar{v}m^* \bmod 2\) using the output \(M'\) from \(\mathcal{A}\). Now, we have

\[
\Pr\left[1 \leftarrow \mathbf{G_3}\right] = \mathrm{Adv}^{\text{sspRLWE}}_{n,q,\chi_r,B_\eta,\bar{v}}(\mathcal{B}_2). \tag{14}
\]

<!-- PDF page 45 -->

By combining Eq. (10) to Eq. (14), we obtain

\[
\mathrm{Adv}^{\text{OW-CPA}}_{\mathsf{NEV\text{-}PKE\text{-}OW}}(\mathcal{A}) = \mathrm{Adv}^{\text{DNTRU}}_{n,q,\chi_f,\chi_g,v}(\mathcal{B}_1) + \mathrm{Adv}^{\text{sspRLWE}}_{n,q,\chi_r,B_\eta,\bar{v}}(\mathcal{B}_2).
\]

This completes the proof of Theorem 4. \(\square\)

*Remark 8.* Note that game \(\mathbf{G_3}\) requires \(u\) to be invertible; thus, the sspRLWE assumption used above has an additional condition that \(h\) is invertible. For our parameter sets, the probability that \(h\) is non-invertible for a uniformly chosen \(h \xleftarrow{\$} R_q\) is significant. Consequently, the condition introduced here does not make much difference to the security of the sspRLWE assumption in practice.

**Theorem 5.** Let \(n, q, k, \eta \in \mathbb{Z}\) and \(v = 1 - x^{n/k}\), \(\bar{v} = (1 + x^{n/k} + \cdots + x^{(k-1)n/k}) \in R_q\) be defined as above. Let \(\chi_f, \chi_g, \chi_r\) be three probability distributions over \(R_q\). Let \(\mathcal{A}\) be an OW-CPA adversary against the NEV-KEM-OW scheme. Then, we can construct two new adversaries \(\mathcal{B}_1\) and \(\mathcal{B}_2\) such that

\[
\mathrm{Adv}^{\text{OW-CPA}}_{\mathsf{NEV\text{-}KEM\text{-}OW}}(\mathcal{A}) = \mathrm{Adv}^{\text{DNTRU}}_{n,q,\chi_f,\chi_g,v}(\mathcal{B}_1) + \mathrm{Adv}^{\text{sspRLWE}}_{n,q,\chi_r,B_\eta,\bar{v}}(\mathcal{B}_2).
\]

The running times of \(\mathcal{B}_1\) and \(\mathcal{B}_2\) are roughly the same as those of \(\mathcal{A}\).

*Proof.* The proof is totally similar to that of Theorem 4. We omit the details here. \(\square\)

### 8.4 Security Proof of NEV-AKE in the CK<sup>+</sup> model

Recall that NEV-AKE is obtained by integrating NEV-KEM-OW and NEV-PKE-OW into the generic construction GC-AKE. Hence, by combining Theorem 2, Theorem 4, Theorem 5, and folding the two DNTRU (resp. sspRLWE) adversaries into one DNTRU (resp. sspRLWE) adversary, we obtain the following theorem, which proves the key indistinguishability of NEV-AKE in the CK<sup>+</sup> model under the ROM.

**Theorem 6.** Let \(n, q, k, \eta \in \mathbb{Z}\) and \(v = 1 - x^{n/k}\), \(\bar{v} = (1 + x^{n/k} + \cdots + x^{(k-1)n/k}) \in R_q\) be defined as above. Let \(\chi_f, \chi_g, \chi_r\) be three probability distributions over \(R_q\). Let \(\mathcal{A}\) be a key indistinguishability adversary against the NEV-AKE in the CK<sup>+</sup> model, controlling \(N\) users and establishing at most \(S\) sessions. Assume that during the running of \(\mathcal{A}\), the random oracles \(\mathsf{H}_{\mathsf{init}}\), \(\mathsf{H}_{\mathsf{resp}}\), \(\mathsf{G}\), and \(\mathsf{H}\) are queried at most \(q_{\mathsf{I}}\), \(q_{\mathsf{R}}\), \(q_{\mathsf{G}}\), and \(q_{\mathsf{H}}\) times, respectively, including queries issued by \(\mathcal{A}\) as well as queries issued by other oracles. Then, we can construct a DNTRU adversary \(\mathcal{B}_1\) and a sspRLWE adversary \(\mathcal{B}_2\) such that

\[
\begin{aligned}
\mathrm{Adv}^{\text{KI-CK}^+}_{\mathsf{NEV\text{-}AKE}}(\mathcal{A}) \le{} & 2S(SN + 2) \cdot \gamma(\mathsf{NEV\text{-}PKE\text{-}OW}.\mathsf{Enc}) \\
& + 4S^3N^2 \cdot \gamma(\mathsf{NEV\text{-}KEM\text{-}OW}.\mathsf{KeyGen}) \\
& + 2S^3N^2 \cdot \gamma(\mathsf{NEV\text{-}KEM\text{-}OW}.\mathsf{Encap}) + \frac{6S^2N^2(q_{\mathsf{R}} + q_{\mathsf{I}})}{\lvert\mathcal{M}\rvert} \\
& + 4S^2N^2 \cdot \delta_{\mathrm{K}} + 12S^2N^2(q_{\mathsf{G}} + 1) \cdot \delta_{\mathrm{P}} \\
& + 40S^2N^2(q_{\mathsf{G}} + 2q_{\mathsf{H}} + q_{\mathsf{I}} + q_{\mathsf{R}}) \cdot \mathrm{Adv}^{\text{DNTRU}}_{n,q,\chi_f,\chi_g,v}(\mathcal{B}_1) \\
& + 40S^2N^2(q_{\mathsf{G}} + 2q_{\mathsf{H}} + q_{\mathsf{I}} + q_{\mathsf{R}}) \cdot \mathrm{Adv}^{\text{sspRLWE}}_{n,q,\chi_r,B_\eta,\bar{v}}(\mathcal{B}_2).
\end{aligned}
\]

<!-- PDF page 46 -->

Here \(\delta_{\mathrm{P}}\) (resp. \(\delta_{\mathrm{K}}\)) denotes the decryption failure rate of NEV-PKE-OW (resp. NEV-KEM-OW). The values \(\gamma(\mathsf{NEV\text{-}PKE\text{-}OW}.\mathsf{Enc})\), \(\gamma(\mathsf{NEV\text{-}KEM\text{-}OW}.\mathsf{KeyGen})\), and \(\gamma(\mathsf{NEV\text{-}KEM\text{-}OW}.\mathsf{Encap})\) are defined in Definition 1, 5. The running times of \(\mathcal{B}_1\) and \(\mathcal{B}_2\) are roughly the same as those of \(\mathcal{A}\).

Similarly, by combining Theorem 3, Theorem 4, and Theorem 5, we obtain the following theorem, which proves the key indistinguishability of NEV-AKE in the CK+ model under the QROM.

**Theorem 7.** Let \(n, q, k, \eta \in \mathbb{Z}\) and \(v = 1 - x^{n/k}\), \(\bar{v} = (1 + x^{n/k} + \cdots + x^{(k-1)n/k}) \in R_q\) be defined as above. Let \(\chi_f, \chi_g, \chi_r\) be three probability distributions over \(R_q\). Let \(\mathcal{A}\) be a key indistinguishability adversary against the NEV-AKE in the CK+ model, controlling \(N\) users and establishing at most \(S\) sessions. Assume that during the running of \(\mathcal{A}\), the random oracles \(\mathsf{H}_{\mathsf{init}}\), \(\mathsf{H}_{\mathsf{resp}}\), \(\mathsf{G}\), and \(\mathsf{H}\) are queried at most \(q_{\mathsf{I}}\), \(q_{\mathsf{R}}\), \(q_{\mathsf{G}}\), and \(q_{\mathsf{H}}\) times, respectively, including quantum queries issued by \(\mathcal{A}\) as well as classical queries issued by other oracles. Then, we can construct a DNTRU adversary \(\mathcal{B}_1\) and a sspRLWE adversary \(\mathcal{B}_2\) such that

\[
\begin{aligned}
\mathrm{Adv}^{\text{KI-CK}^+}_{\mathsf{NEV\text{-}AKE}}(\mathcal{A}) \le{} & 2S(SN + 2) \cdot \gamma(\mathsf{NEV\text{-}PKE\text{-}OW}.\mathsf{Enc}) \\
& + 4S^3N^2 \cdot \gamma(\mathsf{NEV\text{-}KEM\text{-}OW}.\mathsf{KeyGen}) \\
& + 2S^3N^2 \cdot \gamma(\mathsf{NEV\text{-}KEM\text{-}OW}.\mathsf{Encap}) + \frac{8S^2N^2(q_{\mathsf{R}} + q_{\mathsf{I}})}{\sqrt{\lvert\mathcal{M}\rvert}} \\
& + 4S^2N^2 \cdot \delta_{\mathrm{K}} + 96S^2N^2(q_{\mathsf{G}} + 3) \cdot \delta_{\mathrm{P}} \\
& + 120S^2N^2(q_{\mathsf{G}} + 2q_{\mathsf{H}} + q_{\mathsf{I}} + q_{\mathsf{R}} + 1)^{1.5} \cdot \sqrt{\mathrm{Adv}^{\text{DNTRU}}_{n,q,\chi_f,\chi_g,v}(\mathcal{B}_1)} \\
& + 120S^2N^2(q_{\mathsf{G}} + 2q_{\mathsf{H}} + q_{\mathsf{I}} + q_{\mathsf{R}} + 1)^{1.5} \cdot \sqrt{\mathrm{Adv}^{\text{sspRLWE}}_{n,q,\chi_r,B_\eta,\bar{v}}(\mathcal{B}_2)}.
\end{aligned}
\]

Here \(\delta_{\mathrm{P}}\) (resp. \(\delta_{\mathrm{K}}\)) denotes the decryption failure rate of NEV-PKE-OW (resp. NEV-KEM-OW). The values \(\gamma(\mathsf{NEV\text{-}PKE\text{-}OW}.\mathsf{Enc})\), \(\gamma(\mathsf{NEV\text{-}KEM\text{-}OW}.\mathsf{KeyGen})\), and \(\gamma(\mathsf{NEV\text{-}KEM\text{-}OW}.\mathsf{Encap})\) are defined in Definition 1, 5. The running times of \(\mathcal{B}_1\) and \(\mathcal{B}_2\) are roughly the same as those of \(\mathcal{A}\).

In the above two theorems, \(\gamma(\mathsf{NEV\text{-}PKE\text{-}OW}.\mathsf{Enc})\), \(\gamma(\mathsf{NEV\text{-}KEM\text{-}OW}.\mathsf{KeyGen})\), and \(\gamma(\mathsf{NEV\text{-}KEM\text{-}OW}.\mathsf{Encap})\) all appear in the security bounds. We now clarify that all these three values are negligible.

- \(\gamma(\mathsf{NEV\text{-}PKE\text{-}OW}.\mathsf{Enc})\): By Definition 1 and the construction of NEV-PKE-OW, we need to estimate the probability of

  \[
  hr + \mathsf{Pt2noise}(M, \eta) = hr' + \mathsf{Pt2noise}(M', \eta),
  \]

  where \(r, r' \xleftarrow{\$} \chi_r\), \(M, M' \xleftarrow{\$} \{0,1\}^{n/k}\), and \(h\) is the public key sampled by NEV-PKE-OW.KeyGen. In particular, \(h\) is an invertible element in \(R_q\). Hence, the above equation implies

  \[
  r - r' = h^{-1}(\mathsf{Pt2noise}(M', \eta) - \mathsf{Pt2noise}(M, \eta)),
  \]

  For the distribution \(\chi_r\) used in this document (Table 2), the \(r - r'\) still has high min-entropy. Hence, the probability that the above equation holds is negligible, which further implies that value \(\gamma(\mathsf{NEV\text{-}PKE\text{-}OW}.\mathsf{Enc})\) is also negligible.

<!-- PDF page 47 -->

- \(\gamma(\mathsf{NEV\text{-}KEM\text{-}OW}.\mathsf{KeyGen})\): The negligibility of this value is straightforward, since \(f'\) sampled from \(\chi_f\) and \(g\) sampled from \(\chi_g\) both have high min-entropy.
- \(\gamma(\mathsf{NEV\text{-}KEM\text{-}OW}.\mathsf{Encap})\): By a very similar derivation to \(\gamma(\mathsf{NEV\text{-}PKE\text{-}OW}.\mathsf{Enc})\), the \(\gamma(\mathsf{NEV\text{-}KEM\text{-}OW}.\mathsf{Encap})\) here is also negligible.

For the sake of simplicity, we omit detailed estimation of \(\gamma(\mathsf{NEV\text{-}PKE\text{-}OW}.\mathsf{Enc})\), \(\gamma(\mathsf{NEV\text{-}KEM\text{-}OW}.\mathsf{KeyGen})\), \(\gamma(\mathsf{NEV\text{-}KEM\text{-}OW}.\mathsf{Encap})\) for each parameter set of NEV.

## 9 Known Attacks

As shown in Sec. 8, the NEV-AKE protocol is provably secure under the hardness of the NTRU and sspRLWE problems, in both the classical and quantum random oracle models. Leveraging the (tight) reduction from RLWE to sspRLWE presented in Sec. 2.7, together with the fact that NTRU can be viewed as a special case of RLWE, we first examine the most effective known attacks against RLWE problems, and then discuss how these attacks can be adapted to NTRU and sspRLWE. Since the state-of-the-art attacks on RLWE do not exploit the lattice structure, we begin by considering the best known attacks against Asymmetric Learning With Errors (ALWE) [72].

### 9.1 Attacks against ALWE

Solvers for ALWE mainly include primal attacks, dual attacks (against the underlying lattice problems) and direct solving algorithms such as BKW and Arora-Ge [4]. BKW and Arora-Ge attacks need sub-exponentially (or even exponentially) many samples, and thus they are not relevant to the public-key cryptography scenario where only a restricted amount of samples are available. Therefore, for analyzing and evaluating practical lattice-based crypto-systems, we typically consider primal attacks and dual attacks.

Since any bounded centrally symmetric distribution can be regarded as subgaussian for a certain parameter, for simplicity and without loss of generality, we consider the case that secret vector and error vector in \(\mathrm{ALWE}_{n,q,m,\alpha_1,\alpha_2}\) are sampled from subgaussians with parameters \(\alpha_1\) and \(\alpha_2\) respectively. Formally, the problem is to recover \(\mathbf{s}\) from samples

\[
(\mathbf{A}, \mathbf{b} = \mathbf{A}\mathbf{s} + \mathbf{e}) \in \mathbb{Z}_q^{m \times n} \times \mathbb{Z}_q^m \ ,
\]

where \(\mathbf{A} \xleftarrow{\$} \mathbb{Z}_q^{m \times n}\), \(\mathbf{s} \leftarrow \chi_{\alpha_1}^n\) and \(\mathbf{e} \leftarrow \chi_{\alpha_2}^m\). In the following, we first consider the primal/dual attacks adapted to the asymmetric setting in [72], and then consider a variant of the MATZOV attack in [15] also adapted to the asymmetric setting.

**Primal Attack.** The basic intuition behind primal attack is to convert ALWE problem to the corresponding bounded distance decoding (BDD) problem or shortest vector problem by embedding. First, define a \(m\)-dimensional lattice

\[
\Lambda = \{\mathbf{y} \in \mathbb{Z}^m \vert \mathbf{y} = \mathbf{A}\mathbf{x} \bmod q, \mathbf{x} \in \mathbb{Z}_q^n\}.
\]

<!-- PDF page 48 -->

For \(m > n\) the \(m \times n\) matrix \(\mathbf{A}\) has full rank with high probability. Assume that the first \(n\) rows of \(\mathbf{A}\) are independent (otherwise swap the rows to make it), and denote by \(\mathbf{A}_1 \in \mathbb{Z}_q^{n \times n}\) the submatrix by keeping the first \(n\) rows of \(\mathbf{A}\), i.e., \(\mathbf{A} = \begin{pmatrix} \mathbf{A}_1 \\ \mathbf{A}_2 \end{pmatrix}\). Denote \(\mathbf{A}_1\)'s inverse by \(\mathbf{A}_1^{-1} \in \mathbb{Z}_q^{n \times n}\), and let \(\mathbf{A}' = \begin{pmatrix} \mathbf{I}_n \\ \mathbf{A}_2\mathbf{A}_1^{-1} \end{pmatrix}\). Then, we have

\[
\begin{aligned}
\Lambda &= \{\mathbf{y} \vert \mathbf{y} = \mathbf{A}\mathbf{x} \bmod q, \mathbf{x} \in \mathbb{Z}_q^n\} \\
&= \{\mathbf{y} \vert \mathbf{y} = \mathbf{A}'\mathbf{x} \bmod q, \mathbf{x} \in \mathbb{Z}_q^n\} \subset \mathbb{Z}^m \ ,
\end{aligned}
\]

and the columns of the following matrix

\[
\mathbf{B} = \begin{pmatrix} \mathbf{I}_n & 0 \\ \mathbf{A}_2\mathbf{A}_1^{-1} & q\mathbf{I}_{m-n} \end{pmatrix} \in \mathbb{Z}^{m \times m}
\]

constitutes a basis of \(\Lambda\). It is easy to see \(\det(\Lambda) = q^{m-n}\). We have by \(\mathbf{b} = \mathbf{A}\mathbf{s} + \mathbf{e} \bmod q\) that the distance between vector \(\mathbf{b}\) and lattice \(\Lambda\) is \(\lVert\mathbf{e}\rVert\). If we could find the closest lattice point \(\mathbf{u} \in \Lambda\) to \(\mathbf{b}\), then we have \(\mathbf{e} = \mathbf{b} - \mathbf{u}\) with high probability. In other words, the problem can be reduced to bounded distance decoding (BDD) problem on \(\Lambda\), and then one applies the nearest planes algorithm [46] to solve. Furthermore, using Kannan's embedding [44,2] one can reduce BDD to unique shortest vector problem (uSVP). In detail, consider lattice \(\Lambda'\) spanned by the column vectors of the following matrix:

\[
\mathbf{B}' = \begin{pmatrix} \mathbf{I}_n & 0 & \\ \mathbf{A}_2\mathbf{A}_1^{-1} & q\mathbf{I}_{m-n} & \mathbf{b} \\ 0 & 0 & t \end{pmatrix} \in \mathbb{Z}^{(m+1) \times (m+1)},
\]

where \(t \in \mathbb{Z}\) is an ajustable parameter. Theoretically, the algorithm works best when \(t = \lVert\mathbf{e}\rVert\). However, empirical experiments suggest that best performance is achieved when \(t = 1\), which is the typical value we choose. In this case, we have that \(\mathbf{v} = (\mathbf{e}^T, 1)^T \in \mathbb{Z}^{m+1}\) is the unique shortest vector in \(\Lambda'\) with high probability. To summarize, we work on uSVP problem in \(\Lambda'\) to find out the error vector \(\mathbf{e} \in \mathbb{Z}^m\), which is in turn used to solve the system of linear congruences to recover \(\mathbf{s} \in \mathbb{Z}_q^n\), i.e, \(\mathbf{A}\mathbf{s} = \mathbf{b} - \mathbf{e}\). Besides, since every element in vector \(\mathbf{e}\) is sampled from subgaussian \(\chi_{\alpha_2}\), we have \(\lVert\mathbf{v}\rVert \approx \lVert\mathbf{e}\rVert \approx \alpha_2\sqrt{m}\), namely, \(\mathbf{v}\) is of small norm.

One can also make use of the fact that \(\mathbf{s} \xleftarrow{\$} \chi_{\alpha_1}^n\) has small norm in practical lattice-based cryptosystems by considering a variant of the LWE embedding [7,5]. Formally, let \(c = \alpha_2/\alpha_1\) and consider lattice

\[
\Lambda = \left\{ \mathbf{v} = \begin{pmatrix} c\mathbf{x} \\ \mathbf{y} \\ \alpha_2 z \end{pmatrix} \in \mathbb{R}^{n+m+1} \,\middle\vert\, (\mathbf{A} \Vert \mathbf{I}_m \Vert -\mathbf{b})\mathbf{u} = 0 \bmod q, \mathbf{u} = \begin{pmatrix} \mathbf{x} \\ \mathbf{y} \\ z \end{pmatrix} \in \mathbb{Z}^{n+m+1} \right\},
\]

Then the column vectors of matrix

\[
\mathbf{B} = \begin{pmatrix} c\mathbf{I}_n & 0 & 0 \\ -\mathbf{A} & q\mathbf{I}_m & \mathbf{b} \\ 0 & 0 & \alpha_2 \end{pmatrix} \in \mathbb{R}^{(n+m+1) \times (n+m+1)},
\]

<!-- PDF page 49 -->

constitutes a basis of \(\Lambda\). We observe that \(\Lambda\) is of dimension \(m + n + 1\), \(\det(\Lambda) = \alpha_2 c^n q^m\), and that \(\mathbf{v} = (c\mathbf{s}^T, \mathbf{e}^T, \alpha_2)^T \in \mathbb{R}^{m+n+1}\) is a short vector in \(\Lambda\) (and \(\lVert\mathbf{v}\rVert \approx \alpha_2\sqrt{n + m + 1}\)). Therefore, we recover \(\mathbf{s}\) by solving uSVP on lattice \(\Lambda\).

*The Cost of Primal Attack.* As shown above, the computational costs of primal attack is mainly dominated by the cost of solving uSVP problem. The best known SVP solver is the BKZ-\(b\) lattice basis reduction and its variants. Given a \(d\)-dimensional basis as input, the algorithm translates the lattice basis reduction problem to the SVP problem on \(b\)-dimensional sublattice (\(b < d\)). BKZ-\(b\) repeats the SVP solving procedure \(O(d)\) times (the actual number may depend on the specific algorithm used) on different \(b\)-dimensional sublattices to reduce the norm of the basis (of the original \(d\)-dimensional basis). Therefore, the cost of BKZ-\(b\) basis reduction is mainly decided by SVP solving algorithm for \(b\)-dimensional lattice.

Assume that the reduced basis obtained from running BKZ-\(b\) on \(d\)-dimensional lattice basis \(\mathbf{B} \in \mathbb{Z}^{d \times d}\) satisfies the Geometry Series Assumption (GSA), which is the best scenario for adversary. Let \(\hat{\mathbf{B}} = (\hat{\mathbf{b}}_1, \ldots, \hat{\mathbf{b}}_d)\) be a reduced basis, then we have

\[
\lVert\hat{\mathbf{b}}_1\rVert = \delta^d \det(\Lambda)^{1/d}, \qquad \lVert\hat{\mathbf{b}}_i^*\rVert = \delta^{-2d(i-1)/(d-1)} \lVert\hat{\mathbf{b}}_1\rVert,
\]

where \(\delta = ((\pi b)^{1/b} \cdot b/2\pi e)^{\frac{1}{2(b-1)}}\) [18], \(\hat{\mathbf{B}}^* = (\hat{\mathbf{b}}_1^*, \ldots, \hat{\mathbf{b}}_d^*)\) is the orthogonalized matrix of \(\hat{\mathbf{B}}\) (i.e., \(\hat{\mathbf{b}}_1 = \hat{\mathbf{b}}_1^*\)). Specifically, the literatures [5,2] show that when the norm of the projection of the unique shortest vector \(\mathbf{v}\) into the space spanned by the last \(b\) orthogonal vectors \((\hat{\mathbf{b}}_{d-b+1}^*, \ldots, \hat{\mathbf{b}}_d^*)\) is less than \(\lVert\hat{\mathbf{b}}_{d-b+1}^*\rVert\), then the BKZ-\(b\) lattice basis reduction recovers \(\mathbf{v}\).

The norm of \(\mathbf{v}\)'s projection into the space spanned by \(b\) orthogonal vectors \((\hat{\mathbf{b}}_{d-b+1}^*, \ldots, \hat{\mathbf{b}}_d^*)\) approximately equals \(\ell\sqrt{b/d}\), where \(\ell = \lVert\mathbf{v}\rVert\). That is, we assume every component of vector \(\mathbf{v}\)'s projection is of roughly the same size. In this case, the computational cost of primal attack is mainly decided by the minimal value of \(b\) that satisfies the constraint

\[
\ell\sqrt{b/d} \le \delta^{(-d^2 + 2db - d)/(d-1)} \det(\Lambda)^{1/d} \ . \tag{15}
\]

Following [5], our estimation of the complexity of solving uSVP on \(d\)-dimensional lattice is based on that of solving SVP on \(b\)-dimensional lattice, where \(b\) satisfy inequality (15) (namely, the Core-SVP model). Furthermore, we use \(\mathrm{cost}_b = 2^{0.292b}\) [5,11] and \(\mathrm{cost}_b = 2^{0.257b}\) [16] to estimate the complexities of classical and quantum algorithms (for solving SVP on \(b\)-dimensional lattice) respectively.

**Dual Attack.** Dual attack translates the LWE problem to a \(\ell_2\)-norm SIS problem, whose solution is used to solve the decisional LWE by distinguishing between subgaussians (for certain parameters) and uniform distribution over \(\mathbb{Z}_q^n\). The first dual attack was given in [52], which only cares about the error distribution of the LWE-like problem, and thus does not distinguish between LWE and ALWE. In other words, the original dual attack solves ALWE the same way as it does to LWE, and it appears more efficient when \(\alpha_1 \gg \alpha_2\). Formally, let

\[
\Lambda = \{\mathbf{x} \in \mathbb{Z}^m \vert \mathbf{A}^T\mathbf{x} = \mathbf{0} \bmod q\},
\]

<!-- PDF page 50 -->

be a lattice of dimension \(d = m \gg n\). Note that \(\mathbf{A}\) has full rank with high probability and we assume the submatrix \(\mathbf{A}_1 \in \mathbb{Z}_q^{n \times n}\) made up by the first \(n\) columns of \(\mathbf{A}^T\) has rank \(n\) and \(\mathbf{A}^T = (\mathbf{A}_1 \Vert \mathbf{A}_2) \in \mathbb{Z}_q^{n \times m}\). Let \(\mathbf{A}' = (\mathbf{I}_n \Vert \mathbf{A}_1^{-1}\mathbf{A}_2)\). Then, we have that

\[
\Lambda = \{\mathbf{x} \in \mathbb{Z}^m \vert \mathbf{A}^T\mathbf{x} = \mathbf{0} \bmod q\} = \{\mathbf{x} \in \mathbb{Z}^m \vert \mathbf{A}'\mathbf{x} = \mathbf{0} \bmod q\},
\]

and the column vectors of

\[
\mathbf{B} = \begin{pmatrix} q\mathbf{I}_n & -\mathbf{A}_1^{-1}\mathbf{A}_2 \\ 0 & \mathbf{I}_{m-n} \end{pmatrix} \in \mathbb{Z}^{m \times m}
\]

constitute a basis of lattice \(\Lambda\) and \(\det(\Lambda) = q^n\). The dual attack first solves the SIS problem by finding out a short vector \(\mathbf{v} \in \mathbb{Z}^m\) with \(\mathbf{A}^T\mathbf{v} = \mathbf{0} \bmod q\) in lattice \(\Lambda\) with basis \(\mathbf{B}\). It then computes \(u = \langle\mathbf{v}, \mathbf{b}\rangle = \langle\mathbf{v}, \mathbf{e}\rangle \bmod q\) in order to distinguish between subgaussian and uniform distributions. Specifically, if the norm \(\ell = \lVert\mathbf{v}\rVert\) is relatively small, then the value of \(\langle\mathbf{v}, \mathbf{e}\rangle\) is relatively small too and \(u\) can be seen as random variable drawn from subgaussian distribution with standard variance \(\ell\alpha_2\), which can be distinguished from uniform distribution on \(\mathbb{Z}_q\) with probability \(4\exp(-2\pi^2\tau^2)\), where \(\tau = \ell\alpha_2/q\).

Similar as for primal attacks, we can also make use of the fact that \(\mathbf{s} \xleftarrow{\$} \chi_{\alpha_1}^n\) has small norm [5] to optimize the dual attack. Formally, define lattice

\[
\Lambda = \{(c\mathbf{x}^T, \mathbf{y}^T)^T \in \mathbb{R}^{m+n} \mid \mathbf{A}^T\mathbf{x} = \mathbf{y} \bmod q, \mathbf{x} \in \mathbb{Z}^m, \mathbf{y} \in \mathbb{Z}^n\} \ ,
\]

where \(\Lambda\) has dimension \(d = m + n\) and \(c = \frac{\alpha_2}{\alpha_1}\). Then, the column vectors of matrix

\[
\mathbf{B} = \begin{pmatrix} c\mathbf{I}_m & 0 \\ \mathbf{A}^T & q\mathbf{I}_n \end{pmatrix} \in \mathbb{R}^{(m+m) \times (m+n)}
\]

constitutes a basis of lattice \(\Lambda\) with \(\det(\Lambda) = c^m q^n\). Likewise, we find out a short vector \(\mathbf{v} = (c\mathbf{x}^T, \mathbf{y}^T)^T \in \mathbb{R}^{m+n}\) with \(\mathbf{A}^T\mathbf{x} = \mathbf{y} \bmod q\) from \((m + n)\)-dimensional lattice \(\Lambda\) with basis \(\mathbf{B}\), and then compute

\[
u = \langle\mathbf{x}, \mathbf{b}\rangle = \langle\mathbf{y}, \mathbf{s}\rangle + \langle c\mathbf{x}, \mathbf{e}/c\rangle \bmod q,
\]

and therefore distinguish the above \(u\) from uniform. Specifically, the values of \(\langle\mathbf{y}, \mathbf{s}\rangle\) and \(\langle\mathbf{x}, \mathbf{e}\rangle\) are relatively small for small \(\ell = \lVert\mathbf{v}\rVert\). Thus, \(u = \langle\mathbf{y}, \mathbf{s}\rangle + \langle c\mathbf{x}, \mathbf{e}/c\rangle\) can be almost regarded as following subgaussian distribution with parameter \(\ell\alpha_1\). This enable efficient algorithms that distinguish the subgaussian-distributed \(u\) from uniform with probability \(4\exp(-2\pi^2\tau^2)\), where \(\tau = \ell\alpha_1/q\).

*The Cost of Dual Attack.* As shown above, the computational costs of dual attack is mainly dominated by the cost of solving SIS problem and transforming distinguishing attacks into secret recovery attacks (with success probability more than half) for the ALWE problem. We use the model of primal attack to estimate the cost of solving SIS problem. That is, applying BKZ-\(b\) to reduce the basis of \(d\)-dimensional lattice yields a short vector \(\mathbf{v}\) of norm \(\ell = \lVert\mathbf{v}\rVert = \delta^d \det(\Lambda)^{1/d}\).

<!-- PDF page 51 -->

Substituting this into the previous analysis, we distinguish ALWE problem with advantage \(\epsilon = 4\exp(-2\pi^2\tau^2)\), where \(\tau\) is fully decided by \(\ell\) and the actual dual attack algorithm. To obtain the final secret recovery attack with probability greater than 1/2, we need \(1/\epsilon^2\) short vectors. Taking into account that each invocation of the sieving yields \(2^{0.2075b}\) short vectors, we need to repeat it \(R = 1/\max(1, 1/(2^{0.2075b}\epsilon^2))\) times.

Following the cost estimation framework for primal attacks, we adopt the Core-SVP model, which uses the complexity of solving SVP on a \(b\)-dimensional lattice as a (conservative) estimate for solving SVP on a \(d\)-dimensional lattice. Specifically, we set \(\mathrm{cost}_b = 2^{0.292b}\) for classical algorithms and \(\mathrm{cost}_b = 2^{0.257b}\) for quantum algorithms when solving SVP on \(b\)-dimensional lattices. Under this model, the complexity of dual attack is estimated as

\[
1/\max(1, 1/(2^{0.2075b} \cdot 16\exp(-4\pi^2\tau^2))) \cdot \mathrm{cost}_b, \tag{16}
\]

where \(\tau\) is decided by \(b\) and other parameters of the actual dual attack.

**Refined MATZOV Attack (MATZOV<sup>†</sup>).** The MATZOV attack given in [50] is basically a variant of the hybrid-dual attack which splits the attack into three parts: a BKZ lattice reduction stage, a guessing stage and a FFT-based distinguishing stage. Formally, given a LWE problem

\[
(\mathbf{A}, \mathbf{b} = \mathbf{A}\mathbf{s} + \mathbf{e}) \in \mathbb{Z}_q^{m\times n} \times \mathbb{Z}_q^{m} \ ,
\]

where \(\mathbf{A} \xleftarrow{\$} \mathbb{Z}_q^{m\times n}\), \(\mathbf{s} \leftarrow \chi_{\alpha_1}^{n}\) and \(\mathbf{e} \leftarrow \chi_{\alpha_2}^{m}\). Let \(n_{\mathsf{lat}}, n_{\mathsf{enu}}, n_{\mathsf{fft}}\) be integers satisfying \(n = n_{\mathsf{lat}} + n_{\mathsf{enu}} + n_{\mathsf{fft}}\). The matrix \(\mathbf{A}\) and secret \(\mathbf{s}\) can be divided accordingly:

\[
\mathbf{A} = [\mathbf{A}_{\mathsf{enu}}, \mathbf{A}_{\mathsf{fft}}, \mathbf{A}_{\mathsf{lat}}] \in \mathbb{Z}_q^{m\times n_{\mathsf{enu}}} \times \mathbb{Z}_q^{m\times n_{\mathsf{fft}}} \times \mathbb{Z}_q^{m\times n_{\mathsf{lat}}},
\]

\[
\mathbf{s} = \begin{pmatrix} \mathbf{s}_{\mathsf{enu}} \\ \mathbf{s}_{\mathsf{fft}} \\ \mathbf{s}_{\mathsf{lat}} \end{pmatrix} \in \mathbb{Z}_q^{n_{\mathsf{enu}}} \times \mathbb{Z}_q^{n_{\mathsf{fft}}} \times \mathbb{Z}_q^{n_{\mathsf{lat}}}.
\]

The attack works by first performing BKZ lattice reduction on the lattice generated by

\[
\mathbf{B}_{\mathsf{lat}} = \begin{pmatrix} \mathbf{I}_m & \mathbf{0} \\ \mathbf{A}_{\mathsf{lat}}^T & q\mathbf{I}_{n_{\mathsf{lat}}} \end{pmatrix} \in \mathbb{Z}_q^{(m+n_{\mathsf{lat}})\times(m+n_{\mathsf{lat}})}
\]

to obtain a set \(\mathcal{S}\) of \(N\) vectors \((\mathbf{x}, \mathbf{y}) \in \mathbb{Z}_q^{m+n_{\mathsf{lat}}}\) with small Euclidean norm such that \(\mathbf{y} = \mathbf{A}_{n_{\mathsf{lat}}}^T\mathbf{x}\). Then, for each vector \((\mathbf{x}, \mathbf{y}) \in \mathcal{S}\), by the equation \(\mathbf{b} = \mathbf{A}_{\mathsf{enu}}\mathbf{s}_{\mathsf{enu}} + \mathbf{A}_{\mathsf{fft}}\mathbf{s}_{\mathsf{fft}} + \mathbf{A}_{\mathsf{lat}}\mathbf{s}_{\mathsf{lat}} + \mathbf{e}\) we have that

\[
\underbrace{\langle \mathbf{x}, \mathbf{b} - \mathbf{A}_{\mathsf{enu}}\mathbf{s}_{\mathsf{enu}} \rangle}_{= \hat{b}} = \underbrace{\langle \mathbf{x}, \mathbf{A}_{\mathsf{fft}}\mathbf{s}_{\mathsf{fft}} \rangle}_{= \langle \hat{\mathbf{a}}, \mathbf{s}_{\mathsf{fft}} \rangle} + \underbrace{\langle \mathbf{x}, \mathbf{e} \rangle + \langle \mathbf{y}, \mathbf{s}_{\mathsf{lat}} \rangle}_{= \hat{e}}, \tag{17}
\]

where \(\hat{\mathbf{a}} = \mathbf{A}_{\mathsf{fft}}^T\mathbf{x}\), \(\hat{b} = \mathbf{x}^T(\mathbf{b} - \mathbf{A}_{\mathsf{enu}}\mathbf{s}_{\mathsf{enu}})\) and \(\hat{e} = \mathbf{x}^T\mathbf{e} + \mathbf{y}^T\mathbf{s}_{\mathsf{lat}}\). Clearly, if \((\mathbf{e}, \mathbf{s}_{\mathsf{lat}})\) has small Euclidean norm, then \(\hat{e}\) is small. Thus, by correctly guessing \(\mathbf{s}_{\mathsf{enu}}\), we can

<!-- PDF page 52 -->

obtain a new LWE sample \(\hat{b} = \hat{\mathbf{a}}^T\mathbf{s}_{n_{\mathsf{fft}}} + \hat{e}\) in much smaller dimension \(n_{\mathsf{fft}} \ll n\) for each \((\mathbf{x}, \mathbf{y}) \in \mathcal{S}\). Finally, the attack ends by running a FFT-based distinguishing algorithm over \(\mathbb{Z}_q^{\mathsf{fft}}\) which can determine whether a guessed value for \(\mathbf{s}_{\mathsf{enu}}\) is correct or not. The core improvement of the MATZOV attack over previous hybrid-dual attacks such as [34] is the introduction of modulus-switching to speedup the FFT-based distinguishing stage, which greatly reduces the FFT cost from previous \(O(n_{\mathsf{fft}}q^{n_{\mathsf{fft}}})\) to \(O(n_{\mathsf{fft}}p^{n_{\mathsf{fft}}})\) for some much smaller \(p \ll q\) by switching the obtained LWE samples in Equation (17) from \(\mathbb{Z}_q^{n_{\mathsf{fft}}}\) to \(\mathbb{Z}_p^{n_{\mathsf{fft}}}\). The main problem of the MAZOV attack is the requirement of some controversial assumptions in the complexity analysis [24,62].

Recently, Carrier et al. [15] replaced the modulus switching part of the MATZOV attack with a lossy source/quantizing approach, and obtained a variant that is supported by experimentally validated assumptions. Specifically, given integers \(k_{\mathsf{fft}} \ll n_{\mathsf{fft}}\) and a linear code generated by some \(\mathbf{G} \in \mathbb{Z}_q^{n_{\mathsf{fft}}\times k_{\mathsf{fft}}}\) such that for each \(\mathbf{A}_{\mathsf{fft}}^T\mathbf{x}\) there exists a vector \(\mathbf{u} \in \mathbb{Z}_q^{k_{\mathsf{fft}}}\) and a small vector \(\mathbf{e}_{\mathbf{x}} \in \mathbb{Z}_q^{n_{\mathsf{fft}}}\) satisfying \(\mathbf{A}_{\mathsf{fft}}^T\mathbf{x} = \mathbf{G}\mathbf{u} + \mathbf{e}_{\mathbf{x}}\), we can rewrite Equation (17) as follows:

\[
\underbrace{\langle \mathbf{x}, \mathbf{b} - \mathbf{A}_{\mathsf{enu}}\mathbf{s}_{\mathsf{enu}} \rangle}_{= \hat{b}} = \underbrace{\langle \mathbf{u}, \mathbf{G}^T\mathbf{s}_{\mathsf{fft}} \rangle}_{= \langle \mathbf{u}, \mathbf{s}'_{\mathsf{fft}} \rangle} + \underbrace{\langle \mathbf{x}, \mathbf{e} \rangle + \langle \mathbf{y}, \mathbf{s}_{\mathsf{lat}} \rangle + \langle \mathbf{e}_{\mathbf{x}}, \mathbf{s}_{\mathsf{fft}} \rangle}_{= \hat{e}'} . \tag{18}
\]

Now, the attack can be finished by running the FFT-based distinguishing algorithm over \(\mathbb{Z}_q^{k_{\mathsf{fft}}}\), and the FFT cost is reduced from previous \(O(n_{\mathsf{fft}}q^{n_{\mathsf{fft}}})\) to \(O(k_{\mathsf{fft}}q^{k_{\mathsf{fft}}})\). In [15], Carrier et al. demonstrated that their variant of the MATZOV attack is not only supported by experimental evidence but also outperforms the original MATZOV attack [50]. Thus, for more conservative concrete security estimates, one should consider the MATZOV attack in [15], as also remarked in [33].

Since Carrier et al.'s attack [15] only considers symmetric distributions (namely, \(\alpha_1 = \alpha_2\)), we slightly adapt their attack to handle asymmetric distributions. Formally, let \(c = \alpha_2/\alpha_1\), we scale the lattice used in the BKZ lattice reduction stage as follows:

\[
\mathbf{B}'_{\mathsf{lat}} = \begin{pmatrix} c\mathbf{I}_m & \mathbf{0} \\ \mathbf{A}_{\mathsf{lat}}^T & q\mathbf{I}_{n_{\mathsf{lat}}} \end{pmatrix} \in \mathbb{R}^{(m+n_{\mathsf{lat}})\times(m+n_{\mathsf{lat}})}.
\]

By doing this, we can model the distribution of \(\hat{e}'\) in Equation (18) as a Gaussian distribution with parameter \(\ell\alpha_1\), where \(\ell = \lVert(c\mathbf{x}, \mathbf{y}, \mathbf{e}_{\mathbf{x}})\rVert_2\) for each \(\mathbf{y} = \mathbf{A}_{n_{\mathsf{lat}}}^T\mathbf{x}\). For ease of presentation, we refer to our above refined MATZOV attack as MATZOV<sup>†</sup>.

*The Cost of MATZOV<sup>†</sup> Attack.* As shown in [15], the total cost of the MATZOV<sup>†</sup> attack depends on the cost \(T_{\mathrm{sample}}\) for obtaining the set \(\mathcal{S}\) of \(N\) short vectors, \(R\) for the expected number of times to guess \(\mathbf{s}_{\mathsf{enu}}\) correctly, \(T_{\mathsf{dec}}\) for decoding \(\mathbf{e}_{\mathbf{x}}\) from \(\mathbf{A}_{\mathsf{fft}}^T\mathbf{x}\), and \(T_{\mathsf{fft}}\) for running the FFT-based distinguishing algorithm, namely,

\[
T_{cost} = T_{\mathrm{sample}} + R \cdot (N \cdot T_{\mathsf{dec}} + T_{\mathsf{fft}}),
\]

where \(T_{\mathrm{sample}} = 2^{0.292b}\) and \(N = 2^{0.2075b}\) for performing SVP sieving algorithm in \(b\)-dimensional sublattice. For quantum security estimates, in addition to considering quantum SVP sieving cost \(T'_{\mathrm{sample}} = 2^{0.257b}\), we additionally assume that the

<!-- PDF page 53 -->

guessing-then-FFT part can achieve a quantum quadratic speedup [3], namely,

\[
T'_{cost} = T'_{\mathrm{sample}} + \sqrt{R \cdot (N \cdot T_{\mathsf{dec}} + T_{\mathsf{fft}})}.
\]

We note that this will only make our concrete estimates more conservative. Because \(T_{\mathsf{dec}}\) and \(T_{\mathsf{fft}}\) depend strongly on the modulus size, and \(R\) on the sparsity of the secret vector, the above analysis immediately imply that the MATZOV<sup>†</sup> attack may be particularly advantageous for sparse secrets and small modulus.

### 9.2 Solving the DNTRU\(_{n,q,\chi_f,\chi_g,v}\) problem

As discussed in Sec. 2.7, for the setting that \(v = 1 - x^{n/k} \in R_q\) is invertible, the NTRU problem DNTRU\(_{n,q,\chi_f,\chi_g,v}\) is essentially equivalent to the standard NTRU problem (with \(v = 3\)) up to the choices of the secret key distribution. Moreover, the \(\ell_2\)-norm of \(vf' + 1\) is only roughly about \(\sqrt{2}\) times larger than that of \(f'\), which is small as long as \(f'\) is chosen from a small distribution. Thus, one can either solve the NTRU problem by taking \(f = vf' + 1\) as whole just as in the standard lattice attacks against the NTRU problem with secret distributions \((\chi'_f = v\chi_f, \chi_g)\) in lattice \(\mathcal{L}_0^{\perp}(h)\) for \(h = g/f\), or solve the BDD problem on the shifted lattice \(\mathcal{L}_h^{\perp}(-vh)\) by treating it as an RLWE instance \((vh, h = -vhf' + g)\) with secret distribution \(\chi_f\) and noise distribution \(\chi_g\), where

\[
\mathcal{L}_c^{\perp}(a) = \{(u, w) \in R_q = \mathbb{Z}[x]/(x^n + 1) : au + w = c \in R_q\}.
\]

We adopt the latter approach for concrete estimates of our NTRU problem, since the norm of the short vector \((g, f', 1)\) in the latter case---which is independent of \(v\)---is smaller than that of \((f = vf' + 1, -g)\) in the former case. Finally, dual-like attacks---including MATZOV<sup>†</sup>---are not directly applicable to NTRU problems [1].

### 9.3 Solving the sspRLWE\(_{n,q,\chi_r,B_\eta,\bar{v}}\) problem

In Sec. 2.7, we have shown that the sspRLWE problem is polynomially equivalent to the standard DRLWE problem under a reduction that is significantly tighter than reductions exist from RLWE to a shortest vector problem. Moreover, as discussed in [26] regarding the concrete hardness of the RLWE2 problem (which can be seen as a special case of the sspRLWE problem), we believe that, given the current state of the art in solving DRLWE problems, the best known attack against the sspRLWE\(_{n,q,\chi_r,B_\eta,\bar{v}}\) problem must also solve the DRLWE\(_{n,q,\chi_r,B_\eta}\) problem. First, if the DRLWE\(_{n,q,\chi_r,B_\eta}\) problem is hard, then a given DRLWE sample \((a, b = ar + e)\) is indistinguishable from uniform. This implies that no PPT algorithm can extract useful information about \(e\) from such a sample. Second, according to the study in [20,51,14], if there exists an algorithm that solves the sspRLWE\(_{n,q,\chi_r,B_\eta,\bar{v}}\) problem with lower complexity than directly solving the DRLWE\(_{n,q,\chi_r,B_\eta}\) problem, then this would immediately yield a new, more efficient algorithm for the DRLWE\(_{n,q,\chi_r,B_\eta}\) problem---which is not known to exist. Therefore, we directly estimate the concrete hardness of the sspRLWE\(_{n,q,\chi_r,B_\eta,\bar{v}}\) problem by treating it as a standard DRLWE problem DRLWE\(_{n,q,\chi_r,B_\eta}\).

<!-- PDF page 54 -->

### 9.4 Concrete Security Estimates Against Lattice Attacks

The complexity of the attacks depends on the attack type, the number of samples \(m\), and the block size \(b \in \mathbb{Z}\) used in the BKZ-\(b\) algorithm. Therefore, to obtain a conservative overall security estimation for NEV under the nine concrete parameter sets, we enumerate all possible values of \(m\) and \(b\). In detail, Table 6 estimates the complexities of the underlying NTRU and RLWE problems against the aforementioned attacks, where the concrete security estimates against MATZOV<sup>†</sup> are derived from a code that modifies the publicly available implementation by Carrier et al. [15], which can be found at `https://github.com/kevin-carrier/CodedDualAttack`. For comparison, we also provide the figures against the original MATZOV attack [50] given by the LWE estimator [4]. As shown in Table 6, the MATZOV<sup>†</sup> attack appears especially efficient for sparse keys and small moduli---particularly in the high-dimension setting---and it nearly dominates the concrete estimates for all parameters.

Table 6: The Concrete Security Estimates of NEV-AKE (where \(C\) and \(Q\) denotes classical and quantum security, respectively)

| Parameter Set | RLWE Hardness \((m, b, sec)\) / Primal | RLWE Hardness \((m, b, sec)\) / Dual | RLWE Hardness \((m, b, sec)\) / MATZOV | RLWE Hardness \((m, b, sec)\) / MATZOV<sup>†</sup> | NTRU Hardness \((m, b, sec)\) / Primal |
| --- | --- | --- | --- | --- | --- |
| NEV-AKE-C1 | C: (461,463,135) | C: (476,457,133) | C: (512,442,129) | **C: (448,432,129)** | C: (446,453,132) |
| NEV-AKE-C1 | Q: (461,463,118) | Q: (476,457,117) | Q: (512,445,115) | **Q: (426,399,103)** | Q: (446,453,116) |
| **NEV-AKE-R1** | C: (486,464,135) | C: (491,458,133) | **C: (512,450,131)** | C: (504,455,134) | C: (486,464,135) |
| **NEV-AKE-R1** | Q: (486,464,119) | Q: (491,458,117) | Q: (512,453,116) | **Q: (467,414,107)** | Q: (486,464,119) |
| NEV-AKE-C2 | C: (806,1030,300) | C: (841,1019,297) | C: (1024,953,279) | **C: (729,914,268)** | C: (751,912,266) |
| NEV-AKE-C2 | Q: (806,1030,264) | Q: (841,1019,261) | Q: (1024,966,248) | **Q: (688,841,217)** | Q: (751,912,234) |
| **NEV-AKE-R2** | C: (826,975,284) | C: (831,966,282) | C: (1024,916,268) | **C: (860,892,261)** | C: (826,975,284) |
| **NEV-AKE-R2** | Q: (826,975,250) | Q: (831,966,248) | Q: (1024,934,240) | **Q: (740,817,211)** | Q: (826,975,250) |
| NEV-AKE-C3 | C: (1242,2090,610) | C: (1282,2080,607) | C: (2048,1936,565) | **C: (1366,1782,521)** | C: (1296,1871,546) |
| NEV-AKE-C3 | Q: (1242,2090,537) | Q: (1282,2080,534) | Q: (2048,1966,505) | **Q: (1162,1590,410)** | Q: (1296,1871,480) |
| **NEV-AKE-R3** | C: (1421,2043,596) | C: (1491,2029,592) | C: (2048,1897,554) | **C: (1386,1797,526)** | C: (1431,1998,583) |
| **NEV-AKE-R3** | Q: (1421,2043,525) | Q: (1491,2029,521) | Q: (2048,1925,494) | **Q: (1262,1638,422)** | Q: (1431,1998,513) |

### 9.5 Attacks Exploiting Decryption Failures

In line with standard practice for practical lattice-based schemes such as Kyber [11], we select concrete parameters that achieve a negligible decryption failure probability to ensure compactness. Although our estimation model is quite conservative, as discussed in Sec. 4.2, it only considers the scenario where all random coins are honestly sampled from the intended distributions. In practice, however, an adversary may depart from this setting and search across many different values of \(M\) until finding one for which the induced random coins \(\rho\) result in a decryption failure, thus leaking information about the secret key. More alarmingly, after triggering the first failure, the adversary can exploit the directional failure boosting attack [21] to obtain additional decryption failures at a significantly reduced cost.

<!-- PDF page 55 -->

Consequently, to remain on the safe side, one must ensure that even a single failure is difficult to provoke.

We follow the approach of [11] to demonstrate that, for our concrete parameters in Table 2, the corresponding probability of decryption failures is sufficiently low to resist attacks that exploit such failures. Our analysis crucially relies on the simple decryption formula of the underlying PKE and KEM schemes underlying NEV-AKE. Formally, from inequalities (4) and (6) in Sec. 4.2, the decryption failure is determined by the term

\[
\begin{aligned}
p_j &= \sum_y \Pr\left[\langle \hat{e}''_j, y\rangle \ge \tfrac{k\cdot(q-1)}{4}\right] \\
&= \sum_y \Pr\left[\left\langle \sum_{i\in[n/k]} (\hat{g}_i\hat{r}_i + \hat{f}'_i\hat{e}_i) + \hat{e}'_j, y\right\rangle \ge \tfrac{k\cdot(q-1)}{4}\right],
\end{aligned}
\]

where the probability is taken over the random choice of \(\hat{g}_i \xleftarrow{\$} \chi_g, \hat{f}'_i \xleftarrow{\$} \chi_f, \hat{r}_i \xleftarrow{\$} \chi_r, \hat{e}_i \xleftarrow{\$} B_\eta\). For a fixed \(y\), let

\[
p_{j,y} = \Pr\left[\left\langle \sum_{i\in[n/k]} (\hat{g}_i\hat{r}_i + \hat{f}'_i\hat{e}_i) + \hat{e}'_j, y\right\rangle \ge \frac{k\cdot(q-1)}{4}\right],
\]

and \(t_y = \left\langle \sum_{i\in[n/k]} (\hat{g}_i\hat{r}_i + \hat{f}'_i\hat{e}_i), y\right\rangle\). Clearly, the probability of \(p_{j,y}\) is primarily determined by the value of \(t_y\). Moreover, let \(\hat{\mathbf{R}}_i\), \(\hat{\mathbf{E}}_i\) be the coefficient matrices of \(\hat{r}_i, \hat{e}_i\) defined via multiplication over the subring \(S = \mathbb{Z}[Y]/(Y^k + 1)\), and let \(\hat{\mathbf{g}}_i, \hat{\mathbf{f}}'_i, \mathbf{y}\) be the coefficient vectors of \(\hat{g}_i, \hat{f}'_i, y\) in column representation. Then,

\[
\begin{aligned}
t_y &= \left\langle \sum_{i\in[n/k]} (\hat{g}_i\hat{r}_i + \hat{f}'_i\hat{e}_i), y\right\rangle = \left\langle \sum_{i\in[n/k]} (\hat{\mathbf{R}}_i\hat{\mathbf{g}}_i + \hat{\mathbf{E}}_i\hat{\mathbf{f}}'_i), \mathbf{y}\right\rangle \\
&= \mathbf{y}^T \left(\hat{\mathbf{R}}_1 \ldots \hat{\mathbf{R}}_{n/k}\ \ \hat{\mathbf{E}}_1 \ldots \hat{\mathbf{E}}_{n/k}\right) \begin{pmatrix} \hat{\mathbf{g}}_1 \\ \vdots \\ \mathbf{g}_{n/k} \\ \hat{\mathbf{f}}'_1 \\ \vdots \\ \hat{\mathbf{f}}'_{n/k} \end{pmatrix} .
\end{aligned} \tag{19}
\]

For clarity, we first consider the simplified case where \(\chi_g = \chi_f\) is a subgaussian distribution with parameter \(\sigma\)---this exactly matches our parameter sets NEV-AKE-C3 and NEV-AKE-R1/R2/R3. We then explain how to generalize the analysis to the broader setting. Define

\[
\mathbf{v}_y = \mathbf{y}^T \left(\hat{\mathbf{R}}_1 \ldots \hat{\mathbf{R}}_{n/k}\ \hat{\mathbf{E}}_1 \ldots \hat{\mathbf{E}}_{n/k}\right) \in \mathbb{Z}^{2n}.
\]

By concentration inequalities for subgaussian variables [68,5], we have

\[
\Pr\left[t_y > \kappa\sigma\lVert\mathbf{v}_y\rVert\right] \le e^{-\kappa^2/2}. \tag{20}
\]

<!-- PDF page 56 -->

For each \(y \in \{0,1\}^k\), we compute \(p_{j,y}\) numerically and denote the largest such value by \(p^*_{j,y} = \max_y p_{j,y}\). Setting the right-hand side of inequality (20) equal to \(p^*_{j,y}\) gives a specific value \(\kappa = \kappa^*\) (reported in Table 7).

Note that the adversary can make at most a bounded number \(N\) of decryption queries---for example, \(N = 2^{80}\) as specified in the NGCC Call for Proposals [40]. To obtain a decryption failure, the adversary must increase \(\lVert\mathbf{v}_y\rVert\) by a factor \(c\) (e.g., by appropriately choosing \((r, e)\) and \(M\)). This factor \(c\) reduces \(\kappa^*\) by the same factor in inequality (20), so that the resulting failure probability becomes at least \(1/N\). Let \(c^*\) denote the threshold value satisfying

\[
e^{-(\kappa^*/c^*)^2/2} = 2^{-80-\log(n/k)-k}, \tag{21}
\]

where the terms \(\log(n/k) + k\) account for the union bound over \(y \in \{0,1\}^k\) in equation (4) and over \(j \in [n/k]\) in equation (6). This union bound is introduced artificially for the analysis of decryption failures and only relaxes the conditions under which the adversary can trigger a decryption failure within \(N = 2^{80}\) queries. The resulting values of \(c^*\) for our concrete parameters are listed in Table 7.

Now it suffices to estimate the probability of obtaining a vector \(\mathbf{v}_y\) whose norm is \(c\) times larger than the expected value. Let

\[
\mathbf{v}_{i,y} = \mathbf{y}^T \left(\hat{\mathbf{R}}_i\ \hat{\mathbf{E}}_i\right) \in \mathbb{Z}^{2k}.
\]

All \(\mathbf{v}_{i,y}\) are identically distributed, and

\[
\lVert\mathbf{v}_y\rVert^2 = \sum_{i\in\{1,\ldots,n/k\}} \lVert\mathbf{v}_{i,y}\rVert^2.
\]

Let \(D_y\) be the distribution of \(\lVert\mathbf{v}_{i,y}\rVert^2\) with mean \(\mu\). Let \(M_{D_y}(\theta) = \mathbb{E}_{X\sim D_y} e^{\theta X}\) the moment-generating function of \(D_y\), assumed finite for some \(\theta > 0\). Then, by the Chernoff-Cramer inequality [12], we have that

\[
\Pr[\lVert\mathbf{v}_y\rVert^2 \ge c^2 \cdot n\mu/k] \le e^{-n(c^2\mu\theta - \log(M_{D_y}(\theta)))/k} \tag{22}
\]

We perform a numerical computation of \(\lVert\mathbf{v}_{i,y}\rVert^2\) to determine the distribution \((D_y, \mu)\). Since an adversary may maliciously choose \(M \in \{0,1\}^{n/k}\) to influence the distribution of \(\hat{\mathbf{E}}_i\) and thereby increase decryption failures, our numerical computation accounts for the choice of \(M\) as well. Specifically, the \(i\)-th bit \(M_i\) of \(M\) affects only the single matrix \(\hat{\mathbf{E}}_i\). Hence, we can enumerate all possibilities \(M_i \in \{0,1\}\) and \(y \in \{0,1\}^k\) in the numerical computation. For the subsequent analysis, we fix the pair \((M_i, y)\) that maximizes the probability in equation (22) --- this choice represents the most favorable conditions for the adversary's attack.

Finally, the total cost for the adversary to trigger a single decryption failure is given by

\[
\min_{c\ge c^*} \frac{1}{e^{-(\kappa^*/c)^2/2} \cdot e^{-n(c^2\mu\theta - \log(M_{D_y}(\theta)))/k}}
\]

in the classical setting, and

\[
\min_{c\ge c^*} \frac{1}{e^{-(\kappa^*/c)^2/2} \cdot \sqrt{e^{-n(c^2\mu\theta - \log(M_{D_y}(\theta)))/k}}}
\]

<!-- PDF page 57 -->

in the quantum setting. Here, we directly assume that Grover's algorithm yields a square-root speed-up for quantum search, which only makes our analysis more conservative.

Now, we show how to extend the above analysis for the case \(\chi_g \neq \chi_f\). Formally, let \(\chi_g\) and \(\chi_f\) be subgaussian distributions with parameter \(\sigma_g\) and \(\sigma_f\), respectively. By the properties of subgaussian distributions, we have \(\frac{\sigma_f}{\sigma_g}\chi_g\) is subgaussian with parameter \(\sigma_f\). Using the identity

\[
\begin{aligned}
t_y &= \left\langle \sum_{i\in[n/k]} (\hat{\mathbf{R}}_i\hat{\mathbf{g}}_i + \hat{\mathbf{E}}_i\hat{\mathbf{f}}'_i), \mathbf{y}\right\rangle \\
&= \mathbf{y}^T \left(\tfrac{\sigma_g}{\sigma_f}\hat{\mathbf{R}}_1, \ldots, \tfrac{\sigma_g}{\sigma_f}\hat{\mathbf{R}}_{n/k}, \hat{\mathbf{E}}_1, \ldots, \hat{\mathbf{E}}_{n/k}\right) \begin{pmatrix} \tfrac{\sigma_f}{\sigma_g}\hat{\mathbf{g}}_1 \\ \vdots \\ \tfrac{\sigma_f}{\sigma_g}\hat{\mathbf{g}}_{n/k} \\ \hat{\mathbf{f}}'_1 \\ \vdots \\ \hat{\mathbf{f}}'_{n/k} \end{pmatrix} ,
\end{aligned}
\]

we can handle this general case naturally by instead performing a numerical computation of \(\lVert\mathbf{v}'_{i,y}\rVert^2\), where

\[
\mathbf{v}'_{i,y} = \mathbf{y}^t \left(\tfrac{\sigma_g}{\sigma_f}\hat{\mathbf{R}}_i\ \hat{\mathbf{E}}_i\right) \in \mathbb{Z}^{2k}.
\]

We develop a Python script to compute the adversary's optimal cost---attained at \(c = c^*\) for all parameter sets---and report the resulting values in Table 7. In this table, \(\theta\) is the constant appearing in the Chernoff--Cramér inequality, \(\mu^*\) denotes the optimal \(\mu\) for the adversary's choice of \(M_i \in \{0,1\}\), and \(C\) and \(Q\) represent the minimum classical and quantum security bits, respectively. These results confirm that our concrete parameters maintain the claimed security levels against attacks that exploit decryption failures.

Table 7: Cost to trigger a single decryption failure within \(2^{80}\) decryption queries

| Parameter set | Dec. Failure | \(p^*_{j,y}\) | \(\kappa^*\) | \(c^*\) | \(\mu^*\) | \(\theta\) | Bit Security (C,Q) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| NEV-AKE-C1 | \(2^{-161}\) | \(2^{-170}\) | 15.35 | 1.37 | 37.47 | 0.061 | (288, 184) |
| **NEV-AKE-R1** | \(2^{-134}\) | \(2^{-145}\) | 14.18 | 1.26 | 48 | 0.024 | (151, 115) |
| NEV-AKE-C2 | \(2^{-162}\) | \(2^{-173}\) | 15.49 | 1.37 | 21.37 | 0.059 | (324, 202) |
| **NEV-AKE-R2** | \(2^{-158}\) | \(2^{-170}\) | 15.35 | 1.36 | 32 | 0.05 | (369, 224) |
| NEV-AKE-C3 | \(2^{-163}\) | \(2^{-175}\) | 15.58 | 1.37 | 18.74 | 0.152 | (1098, 589) |
| **NEV-AKE-R3** | \(2^{-147}\) | \(2^{-160}\) | 14.89 | 1.31 | 26.67 | 0.056 | (542, 311) |

<!-- PDF page 58 -->

### 9.6 Attacks against Symmetric Primitives

The overall security of NEV-AKE relies not only on the hardness of the underlying mathematical problems, but also closely on the security of several symmetric primitives it invokes, such as collision-resistant hash functions, pseudorandom number generators, and key derivation functions. In Sec. 6.3, we instantiate these primitives with SHA3 and SHAKE256. This instantiation rests on a clear security assumption: they provide the required collision resistance, preimage resistance, and pseudorandomness at the level matching our concrete security parameter in both the classical and quantum setting.

Crucially, NEV-AKE is designed and proven secure by treating these symmetric primitives as idealised black boxes throughout the security reduction. This means that the proof does not depend on the internal details or specific algebraic structure of SHA3 or SHAKE256, but only on its external input-output behaviour and the expected security metrics. Such a highly modular abstraction offers strong cryptographic agility: in the future, should any major cryptanalytic breakthrough against SHA3 or SHAKE256 emerge---for instance, collision or preimage attacks significantly more efficient than anticipated---that would undermine the prescribed security strength in either the classical or quantum setting, we would not need to redesign the core public-key framework of NEV-AKE nor invalidate its existing security reduction. In practice, one would simply replace SHA3 or SHAKE256 with another well-analysed, standardised algorithms that provide an equivalent interface, and the overall scheme architecture and core logic would remain unchanged, thereby swiftly restoring and maintaining the actual security margin of the scheme.

## 10 Side-Channel Vulnerabilities and Countermeasures

To the best of our knowledge, existing design and implementation of NEV-KEM-OW and NEV-PKE-OW follow a constant-time design paradigm, where the execution time is independent of secret-dependent values. Consequently, timing-based side-channel leakage is not expected to be exploitable in practice.

Regarding physical side channels such as power consumption and electromagnetic leakage, although there exist constructions that aim to achieve leakage resilience, they often incur prohibitive overhead and are therefore impractical for real-world deployments. Instead, we argue that having a clear and systematic understanding of the inherent side-channel vulnerabilities of the algorithm, together with targeted and efficient countermeasures, is of primary importance for achieving practical security.

NEV-KEM-OW and NEV-PKE-OW share similar structures in their KeyGen and Decap (resp., Dec) procedures. As a result, they exhibit essentially the same side-channel leakage behaviors, and admit equivalent countermeasure designs. To avoid redundant exposition, we present our analysis only for NEV-KEM-OW, and the same reasoning applies to NEV-PKE-OW in a straightforward manner.

<!-- PDF page 59 -->

### 10.1 Security Analysis

**Key Generation Phase.** In NEV-KEM-OW, sensitive information mainly includes the secret key \(sk\) and its derived intermediate variables during computation. Among them, the secret key vector \(sk\) is the most critical confidential data, whose security directly determines the overall security of the scheme. Fig. 8 illustrate NEV-KEM-OW key generation flow, where red denotes sensitive information and operations, and blue denotes non-sensitive information.

**Fig. 8:** NEV-KEM-OW key-generation procedure and side-channel vulnerabilities

> **[Figure description]** Flow diagram of NEV-KEM-OW key generation. Red outlines/text denote sensitive information and operations; blue denotes non-sensitive information. Circles are values, rectangles are operations, diamonds are checks, the small square \(\circ\) is a combining operation. Node list: circles \(rnd\) (red), \(\sigma\) (red), \(g\) (red), \(\hat{g}\) (red), \(f'\) (red), \(v^{-1}\) (blue), \(f\) (red), \(\hat{f}\) (red), \(\hat{f}^{-1}\) (red), \(\hat{h}\) (blue); rectangles \(H_1\) (red), upper \(SamplePoly\) (red), upper \(NTT\) (red), lower \(SamplePoly\) (red), \(+\) (red), lower \(NTT\) (red), \(Inverse\) (red), small square \(\circ\) (red); diamonds \(\exists\, g^{-1}?\) (red) and \(\exists\, f^{-1}?\) (red). Edge labels printed: "not" (twice). All arrows, in order:
>
> 1. \(rnd\) -> \(H_1\) -> \(\sigma\).
> 2. \(\sigma\) -> upper \(SamplePoly\) (arrow leaves the top of \(\sigma\), goes up and right into the left side of the box) -> \(g\) -> diamond \(\exists\, g^{-1}?\).
> 3. Diamond \(\exists\, g^{-1}?\), branch labelled "not": from the top of the diamond up, then left, then down into the top of upper \(SamplePoly\) (loop back for resampling).
> 4. Diamond \(\exists\, g^{-1}?\), unlabelled (accepting) branch: from its right corner right and up into the bottom of upper \(NTT\).
> 5. Upper \(NTT\) -> (right, then down) -> \(\hat{g}\) (left side) -> small square \(\circ\) (left input).
> 6. \(\sigma\) -> lower \(SamplePoly\) (arrow leaves the bottom of \(\sigma\), goes down and right into the left side of the box) -> \(f'\) -> \(+\) (top input).
> 7. \(v^{-1}\) (blue) -> \(+\) (bottom input).
> 8. \(+\) -> \(f\) -> diamond \(\exists\, f^{-1}?\).
> 9. Diamond \(\exists\, f^{-1}?\), branch labelled "not": from the bottom of the diamond down, then left, then up into the bottom of lower \(SamplePoly\) (loop back for resampling).
> 10. Diamond \(\exists\, f^{-1}?\), accepting branch: from its top up into the bottom of lower \(NTT\).
> 11. Lower \(NTT\) -> (right, then down) -> \(\hat{f}\) (top) -> (down) -> \(Inverse\) -> \(\hat{f}^{-1}\).
> 12. \(\hat{f}^{-1}\) -> (up) -> small square \(\circ\) (bottom input).
> 13. Small square \(\circ\) -> (up) -> \(\hat{h}\) (blue).

During key generation, two polynomials \(f'\) and \(g\) are first randomly sampled and checked for invertibility. Since both \(f'\) and \(g\) are sensitive, the sampling procedure and invertibility testing must be protected. Subsequently, these polynomials are transformed into the NTT domain, where polynomial inversion is performed. Therefore, both the NTT transformation and inversion operations in the NTT domain require protection.

**Decapsulation Phase.** During the decapsulation procedure in NEV-KEM-OW, the secret key \(sk\) and its derived variables remain sensitive throughout the computation. In fact, the secret key \(sk\) is first multiplied with the ciphertext \(c\) in the NTT domain, then the result is transformed back to the arithmetic domain, and the plaintext is recovered via the Noise2Pt algorithm. Throughout the decapsulation process, the NTT operations and Noise2Pt require protection:

### 10.2 A Discussion on Masking Countermeasures

In the propagation paths of sensitive information in NEV-KEM-OW, linear operations such as polynomial addition and multiplication in the NTT domain can be computed in a share-wise manner.

<!-- PDF page 60 -->

In contrast, nonlinear operations, including polynomial sampling, polynomial inversion, invertibility testing, Noise2Pt, Pt2Noise, and ciphertext comparison, constitute the main challenges for masking and require dedicated secure designs. In the remainder of this subsection, we denote by \(d\) the masking order.

**Polynomial Sampling.** The polynomial sampling procedure in NEV-KEM-OW first generates random bytes using a PRG, then produces polynomials following a binomial distribution via the CBD algorithm, and finally generates polynomials with specific distributions using the Ternary algorithm.

*Masked PRG.* The PRG is implemented using the Keccak algorithm. Masking for Keccak has been extensively studied in the literature. Existing masking schemes for Keccak are well developed, and their main computational overhead is typically dominated by the nonlinear layer, resulting in a cost of \(O(d^2)\) for a masking order of \(d\).

*Masked CBD Function.* The CBD\(_\eta\) function maps random bits to polynomial coefficients following a discrete Gaussian-like distribution. The standard method computes \(f_i = a - b\), where \(a\) and \(b\) are Hamming weights of bit partitions (say, \(x\) and \(y\)). The main challenge of Masked CBD Function is the conversion from Boolean-masked inputs to arithmetic outputs.

A straightforward approach is proposed in [57]. It first applies multiple Boolean-to-Arithmetic (B2A) conversions to map the input into the arithmetic domain, where the Hamming weight is subsequently computed. More precisely, for a \(k\)-bit Boolean-masked input with two shares \((x_1, x_2)\), the bits are processed individually. For each bit position \(j\), a one-bit B2A conversion is performed to transform the \(j\)-th bit from Boolean masking to arithmetic masking, yielding arithmetic shares. The masked Hamming weight is then obtained by summing over all \(k\) bit positions. This approach requires \(2k\) B2A calls and incurs a complexity of \(O(kd^2)\). A more efficient method is introduced in [64]. Leveraging a bit-slicing technique, it computes the Hamming weight directly in the Boolean domain, and performs only a single B2A conversion at the end, with input bit-width \(\lambda = \log_2(k+1) + 1\), to convert the result into the arithmetic domain. This approach achieves a reduced complexity of \(O(d^2 \log_2 k)\).

*Masked Ternary Function.* The Ternary function first invokes the PRG and CBD functions. Since the masking strategies for these components have already been given, we only need to replace the AND operation with masked multiplication. For masked multiplication [41] proposed an NI-secure masked multiplication scheme with complexity \(O(d^2)\), requiring \(\frac{d(d-1)}{2}\) random values and no additional storage. The Ternary function invokes AND a total of \(\frac{N}{8} \cdot \frac{N}{8}\) times, and thus the total complexity of masked multiplication is\(O(N^2d^2)\). The CBD module inside the Ternary function has been discussed in previous parts. In general, the cost overhead is approximately \(O(d^2)\).

<!-- PDF page 61 -->

**Masked Pt2Noise Module.** The Pt2Noise module converts a plaintext bit string \(M\) of length \(\ell = n/k\) to be encoded into a polynomial \(m\) over the ring \(\mathbb{Z}_q[x]/(x^n+1)\) whose coefficients follow a centered binomial distribution. More specifically, the algorithm consists of the following three stages:

1. Use XOR random masking to mix the plaintext. This stage consists entirely of linear operations.
2. Randomize and encode the plaintext bit matrix. This part partitions and permutes the bit stream block by block and is also linear.
3. Generate the plaintext polynomial \(m\) following a centered binomial distribution. This part corresponds to the CBD module. This function inside the Ternary function has been discussed in previous parts. In general, the cost overhead is approximately \(O(d^2)\).

In general, the cost overhead is approximately \(O(d^2 \log_2 k)\).

**Masked Noise2Pt Module.** The Noise2Pt module converts a polynomial \(w = w_0+w_1x+\cdots+w_{n-1}x^{n-1}\) whose coefficients follow a centered binomial distribution into a plaintext bit string \(M\) of length \(\ell = n/k\).

For each coefficient, the procedure consists of three stages:

1. **Centering:** \(\tilde{w}_i = w_i - \frac{q+1}{2} \bmod {}^{\pm}q\),
2. **Aggregation:** \(t_j = \sum_{i \equiv j \bmod (n/k)} \lvert\tilde{w}_i\rvert\);
3. **Decision:** \(M_j = \begin{cases} 1, & t_j < \frac{k(q-1)}{4}, \\ 0, & \text{otherwise.} \end{cases}\)

First of all, we consider the masked centering. The centering operation is essentially a conditional reduction: \(\tilde{w}_i = \begin{cases} w_i, & w_i < \frac{q}{2}, \\ w_i - q, & \text{otherwise,} \end{cases}\) which is nonlinear and cannot be implemented directly in the arithmetic masked domain. A practical approach is to convert this decision into the Boolean domain using the most significant bit (MSB): \(\mathrm{MSB}(w_i) = \begin{cases} 1, & w_i < \frac{q}{2}, \\ 0, & \text{otherwise} \end{cases}\). For \(w_i\) in arithmetic masking form \(w_i = w_i^{(1)} + \cdots + w_i^{(d)} \bmod q\), the procedure is as follows:

1. Compute masked shares of \(w_i - \frac{q+1}{2}\).
2. Convert to Boolean masking using an Arithmetic-to-Boolean (A2B) conversion (e.g., [64]), with complexity \(O(d^2 \log k)\), where \(k\) is the bit-length.
3. Extract the MSB in the Boolean domain share-wise.
4. Compute the centered value using masked multiplication: \(\tilde{w}_i = w_i \cdot \mathrm{MSB}(w_i) + (w_i - q) \cdot (1 - \mathrm{MSB}(w_i))\).

Therefore, the cost of centering a single coefficient is \(O(d^2 \log p)\).

Then, we consider the masked absolute value and aggregation. The computation of \(t_j = \sum \lvert\tilde{w}_i\rvert\) consists of following two steps.

<!-- PDF page 62 -->

- Step 1: Absolute value \(\lvert\tilde{w}_i\rvert = \begin{cases} \tilde{w}_i, & \tilde{w}_i < \frac{q}{2}, \\ q - \tilde{w}_i, & \text{otherwise} \end{cases}\) is nonlinear and implemented in the Boolean domain using MSB: \(\lvert\tilde{w}_i\rvert = \tilde{w}_i \cdot (1 - \mathrm{MSB}(w_i))\). Note that the A2B conversion computed during centering can be reused here. A masked refreshing step is applied to obtain fresh Boolean shares with cost \(O(d^2)\), followed by one masked multiplication with cost \(O(d^2)\).
- Step 2: Summation. Since summation is not modulo \(q\), it must be performed in a larger domain \(\mathbb{Z}_r\) such that \(r > k^2\).
  - First, convert \(\lvert\tilde{w}_i\rvert\) from Boolean to arithmetic masking in \(\mathbb{Z}_r\) using B2A with overhead complexity of \(O(d^2 \log(\log r))\).
  - Then directly perform masked summation \(t_j = \sum \lvert\tilde{w}_i\rvert\).

  Thus, the total complexity of aggregation is \(O(d^2 \log(\log r))\).

Finally, we consider the masked decision. It is also nonlinear and must be implemented in the Boolean domain. This requires an A2B conversion with complexity \(O(d^2 \log(\log r))\) and a Boolean comparison. Therefore, the total complexity of the decision step is dominated by A2B conversion \(O(d^2 \log(\log r))\).

**Masked Polynomial Inversion Module.** Polynomial inversion is performed through a sequence of polynomial multiplications. Each polynomial multiplication can be protected using a standard masked multiplication scheme such as ISW [41]. Concretely, the multiplication of two shared values is carried out securely in the masked domain, with a cost of \(O(d^2)\) per multiplication.

In addition, polynomial inversion requires checking whether the coefficients in the NTT domain are zero, in order to determine invertibility. Since these coefficients are secret-shared values over the prime field, this step reduces to a masked zero-testing problem.

**Masked Zero-Testing.** Let \(x \in \mathbb{F}_p\) be a secret value represented in arithmetic masking with \(d\) shares:

\[
x = x_1 + x_2 + \cdots + x_d \bmod p.
\]

The goal is to determine whether \(x = 0\), i.e., to compute a Boolean output

\[
b = \begin{cases} 1, & x = 0, \\ 0, & x \neq 0, \end{cases}
\]

where the output \(b\) is not required to be masked.

Coron et al. [19] gives an approach for this problem. The approach iteratively multiplies by random invertible elements \(u_i\) and performs linear mask refreshing, thereby transforming the shares into a form satisfying

\[
u_1 \cdot \ldots \cdot u_d \cdot x = B_1 + \cdots + B_d \bmod q.
\]

Afterwards, all shares are added together to reconstruct \(b\). If the original secret satisfies \(x = 0\), then \(B = 0\); otherwise, \(B\) is a uniformly random nonzero value in \(\mathbb{Z}_q^*\). Then, one can direct check if \(B\) is zero or not, without leaking the value of \(x\). This approach incurs an overhead of complexity \(O(d^2)\).

<!-- PDF page 63 -->

## References

1\. Martin R. Albrecht, Benjamin R. Curtis, Amit Deo, Alex Davidson, Rachel Player, Eamonn W. Postlethwaite, Fernando Virdia, and Thomas Wunderer. Estimate all the LWE, NTRU schemes! Cryptology ePrint Archive, Paper 2018/331, 2018.

2\. Martin R. Albrecht, Florian Göpfert, Fernando Virdia, and Thomas Wunderer. Revisiting the expected cost of solving usvp and applications to lwe. In Tsuyoshi Takagi and Thomas Peyrin, editors, *Advances in Cryptology – ASIACRYPT 2017*, pages 297–322, Cham, 2017. Springer International Publishing.

3\. Martin R. Albrecht and Yixin Shen. Quantum augmented dual attack. Cryptology ePrint Archive, Paper 2022/656, 2022.

4\. Matin R. Albrecht, Rachel Player, and Sam Scott. On the concrete hardness of learning with errors. *In Journal of Mathematical Cryptology*, 9:169–203, oct 2015.

5\. Erdem Alkim, Léo Ducas, Thomas Pöppelmann, and Peter Schwabe. Post-quantum key exchange-a new hope. In *USENIX Security Symposium 2016*, 2016.

6\. Andris Ambainis, Mike Hamburg, and Dominique Unruh. Quantum security proofs using semiclassical oracles. In *Advances in Cryptology – CRYPTO 2019*, pages 269–295. Springer, 2019.

7\. Shi Bai and Steven D. Galbraith. Lattice decoding attacks on binary lwe. In Willy Susilo and Yi Mu, editors, *Information Security and Privacy*, pages 322–337, Cham, 2014. Springer International Publishing.

8\. Shi Bai, Adeline Langlois, Tancréde Lepoint, Damien Stehlé, and Ron Steinfeld. Improved security proofs in lattice-based cryptography: Using the rényi divergence rather than the statistical distance. In Tetsu Iwata and Jung Hee Cheon, editors, *Advances in Cryptology – ASIACRYPT 2015*, pages 3–24. Springer, 2015.

9\. Daniel V. Bailey, Daniel Coffin, Adam Elbirt, Joseph H. Silverman, and Adam D. Woodbury. NTRU in constrained devices. In *CHES 2001*, pages 262–272. Springer, 2001.

10\. W. Banaszczyk. New bounds in some transference theorems in the geometry of numbers. *Mathematische Annalen*, 296:625–635, 1993.

11\. J. Bos, L. Ducas, E. Kiltz, T. Lepoint, V. Lyubashevsky, J. M. Schanck, P. Schwabe, G. Seiler, and D. Stehle. Crystals-Kyber: A CCA-secure module-lattice-based KEM. In *2018 IEEE European Symposium on Security and Privacy (EuroS&P)*, pages 353–367, 2018.

12\. Stéphane Boucheron, Gábor Lugosi, and Pascal Massart. *Concentration inequalities: A nonasymptotic theory of independence*. Oxford University Press, 2013.

13\. Zvika Brakerski and Nico Döttling. Lossiness and entropic hardness for ring-LWE. In *Theory of Cryptography Conference*, pages 1–27. Springer, 2020.

14\. Jinzheng Cao, Haodong Jiang, and Qingfeng Cheng. Refined attack on LWE with hints: Constructing lattice via gaussian elimination. In Yael Tauman Kalai and Seny F. Kamara, editors, *Advances in Cryptology – CRYPTO 2025*, LNCS, pages 385–416. Springer, 2025.

15\. Kevin Carrier, Charles Meyer-Hilfiger, Yixin Shen, and Jean-Pierre Tillich. Assessing the impact of a variant of matzov’s dual attack on kyber. In *Advances in Cryptology – CRYPTO 2025*, pages 444–476. Springer, 2025.

16\. André Chailloux and Johanna Loyer. Lattice sieving via quantum random walks. In Mehdi Tibouchi and Huaxiong Wang, editors, *Advances in Cryptology – ASIACRYPT 2021*, pages 63–91, Cham, 2021. Springer International Publishing.

17\. Cong Chen, Oussama Danba, Jeffrey Hoffstein, Andreas Hülsing, Joost Rijneveld, John M. Schanck, Tsunekazu Saito, Peter Schwabe, William Whyte, Keita Xagawa, Takashi Yamakawa, and Zhenfei Zhang. NTRU-submission to the NIST post-quantum project, 2019.

18\. Yuanmi Chen. Lattice reduction and concrete security of fully homomorphic encryption. *Dept. Informatique, ENS, Paris, France, PhD thesis*, 2013.

19\. Jean-Sébastien Coron, François Gérard, Simon Montoya, and Rina Zeitoun. High-order polynomial comparison and masking lattice-based encryption. *IACR Trans. Cryptogr. Hardw. Embed. Syst.*, 2023(1):153–192, 2023.

20\. Dana Dachman-Soled, Léo Ducas, Huijing Gong, and Mélissa Rossi. LWE with side information: Attacks and concrete security estimation. In Daniele Micciancio and Thomas Ristenpart, editors, *Advances in Cryptology – CRYPTO 2020*, pages 329–358. Springer, 2020.

21\. Jan-Pieter D’Anvers, Mélissa Rossi, and Fernando Virdia. (one) failure is not an option: Bootstrapping the search for failures in lattice-based encryption schemes. In Anne Canteaut and Yuval Ishai, editors, *Advances in Cryptology – EUROCRYPT 2020*, pages 3–33. Springer, 2020.

22\. Jan-Pieter DÁnvers, Frederik Vercauteren, and Ingrid Verbauwhede. The impact of error dependencies on ring/mod-lwe/lwr based schemes. In *International Conference on Post-Quantum Cryptography*, pages 103–115. Springer, 2019.

<!-- PDF page 64 -->

23\. Léo Ducas, Vadim Lyubashevsky, and Thomas Prest. Efficient identity-based encryption over NTRU lattices. In Palash Sarkar and Tetsu Iwata, editors, *Advances in Cryptology – ASIACRYPT 2014*, pages 22–41. Springer, 2014.

24\. Léo Ducas and Ludo N. Pulles. Does the?dual-sieve attack on?learning with?errors even work? In Helena Handschuh and Anna Lysyanskaya, editors, *Advances in Cryptology – CRYPTO 2023*, pages 37–69, Cham, 2023. Springer Nature Switzerland.

25\. Julien Duman, Kathrin Hövelmanns, Eike Kiltz, Vadim Lyubashevsky, Gregor Seiler, and Dominique Unruh. A thorough treatment of highly-efficient NTRU instantiations. Cryptology ePrint Archive, Paper 2021/1352, 2021.

26\. Julien Duman, Kathrin Hövelmanns, Eike Kiltz, Vadim Lyubashevsky, Gregor Seiler, and Dominique Unruh. A thorough treatment of highly-efficient ntru instantiations. In *IACR International Conference on Public-Key Cryptography*, pages 65–94. Springer, 2023.

27\. Pierre-Alain Fouque, Jeffrey Hoffstein, Paul Kirchner, Vadim Lyubashevsky, Thomas Pornin, Thomas Prest, Thomas Ricosset, Gregor Seiler, William Whyte, and Zhenfei Zhang. Falcon: Fast-fourier lattice-based compact signatures over NTRU, 2016.

28\. Pierre-Alain Fouque, Paul Kirchner, Thomas Pornin, and Yang Yu. BAT: Small and fast kem over NTRU lattices. *IACR Transactions on Cryptographic Hardware and Embedded Systems*, 2022(2):240–265, 2022.

29\. Atsushi Fujioka, Koutarou Suzuki, Keita Xagawa, and Kazuki Yoneyama. Strongly secure authenticated key exchange from factoring, codes, and lattices. In Marc Fischlin, Johannes Buchmann, and Mark Manulis, editors, *PKC 2012*, LNCS, pages 467–484. Springer, 2012.

30\. Atsushi Fujioka, Koutarou Suzuki, Keita Xagawa, and Kazuki Yoneyama. Practical and post-quantum authenticated key exchange from one-way secure key encapsulation mechanism. In Kefei Chen, Qi Xie, Weidong Qiu, Ninghui Li, and Wen-Guey Tzeng, editors, *ASIA CCS 2013*, pages 83–94. ACM, 2013.

31\. Eiichiro Fujisaki and Tatsuaki Okamoto. Secure integration of asymmetric and symmetric encryption schemes. In Michael Wiener, editor, *Advances in Cryptology – CRYPTO 1999*, pages 537–554. Springer, 1999.

32\. Nicolas Gama and Phong Q. Nguyen. New chosen-ciphertext attacks on NTRU. In Tatsuaki Okamoto and Xiaoyun Wang, editors, *PKC 2007*, pages 89–106. Springer, 2007.

33\. Lewis Glabush, Patrick Longa, Michael Naehrig, Chris Peikert, Douglas Stebila, and Fernando Virdia. FrodoKEM: A CCA-secure learning with errors key encapsulation mechanism. *IACR Communications in Cryptology*, 2(3), 2025.

34\. Qian Guo and Thomas Johansson. Faster dual lattice attacks for?solving lwe with?applications to?crystals. In Mehdi Tibouchi and Huaxiong Wang, editors, *Advances in Cryptology – ASIACRYPT 2021*, pages 33–62, Cham, 2021. Springer International Publishing.

35\. Jens Hermans, Frederik Vercauteren, and Bart Preneel. Speed records for NTRU. In Josef Pieprzyk, editor, *Topics in Cryptology - CT-RSA 2010*, pages 73–88. Springer, 2010.

36\. Jeffrey Hoffstein, Jill Pipher, and Joseph H. Silverman. NTRU: A ring-based public key cryptosystem. In Joe P. Buhler, editor, *Algorithmic Number Theory*, pages 267–288. Springer, 1998.

37\. Jeffrey Hoffstein and Joseph H. Silverman. Optimizations for NTRU. In Joe P. Buhler, editor, *Proc. the Conf. on Public Key Cryptography and Computational Number Theory*, pages 77–88. Springer, 2000.

38\. Kathrin Hövelmanns, Eike Kiltz, Sven Schäge, and Dominique Unruh. Generic authenticated key exchange in the quantum random oracle model. In Aggelos Kiayias, Markulf Kohlweiss, Petros Wallden, and Vassilis Zikas, editors, *PKC 2020*, Lecture Notes in Computer Science, pages 389–422. Springer, 2020.

39\. Nick Howgrave-Graham, Phong Q. Nguyen, David Pointcheval, John Proos, Joseph H. Silverman, Ari Singer, and William Whyte. The impact of decryption failures on the security of NTRU encryption. In Dan Boneh, editor, *Advances in Cryptology – CRYPTO 2003*, pages 226–246. Springer, 2003.

40\. China Institute of Commercial Cryptography Standards. Call for proposals for the next-generation public-key cryptographic algorithms, 2025.

41\. Yuval Ishai, Amit Sahai, and David A. Wagner. Private circuits: Securing hardware against probing attacks. In Dan Boneh, editor, *Advances in Cryptology - CRYPTO 2003, 23rd Annual International Cryptology Conference, Santa Barbara, California, USA, August 17-21, 2003, Proceedings*, Lecture Notes in Computer Science, pages 463–481. Springer, 2003.

42\. Frederik Vercauteren Jan-Pieter D’Anvers and Ingrid Verbauwhede. The impact of error dependencies on ring/mod-lwe/lwr based schemes. In *International Conference on Post-Quantum Cryptography*, pages 103–115. Springer, 2019.

<!-- PDF page 65 -->

43\. Haodong Jiang, Zhenfeng Zhang, Long Chen, Hong Wang, and Zhi Ma. IND-CCA-secure key encapsulation mechanism in the quantum random oracle model, revisited. In Hovav Shacham and Alexandra Boldyreva, editors, *CRYPTO 2018*, volume 10993 of *LNCS*, pages 96–125. Springer, 2018.

44\. Ravi Kannan. Minkowski’s convex body theorem and integer programming. *Mathematics of Operations Research*, 12(3):415–440, 1987.

45\. Hugo Krawczyk. HMQV: A high-performance secure diffie-hellman protocol. In Victor Shoup, editor, *CRYPTO 2005*, LNCS, pages 546–566. Springer, 2005.

46\. Richard Lindner and Chris Peikert. Better key sizes (and attacks) for LWE-based encryption. In Aggelos Kiayias, editor, *Topics in Cryptology – CT-RSA 2011*, volume 6558 of *LNCS*, pages 319–339. Springer, 2011.

47\. Adriana López-Alt, Eran Tromer, and Vinod Vaikuntanathan. On-the-fly multiparty computation on the cloud via multikey fully homomorphic encryption. In *STOC 2012*, pages 1219–1234, 2012.

48\. You Lyu and Shengli Liu. Two-message authenticated key exchange from public-key encryption. In Gene Tsudik, Mauro Conti, Kaitai Liang, and Georgios Smaragdakis, editors, *Computer Security - ESORICS 2023 - 28th European Symposium on Research in Computer Security, The Hague, The Netherlands, September 25-29, 2023, Proceedings, Part I*, volume 14344 of *Lecture Notes in Computer Science*, pages 414–434. Springer, 2023.

49\. Vadim Lyubashevsky, Chris Peikert, and Oded Regev. On ideal lattices and learning with errors over rings. In Henri Gilbert, editor, *Advances in Cryptology – EUROCRYPT 2010*, volume 6110 of *LNCS*, pages 1–23. Springer, 2010.

50\. IDF MATZOV. Report on the security of lwe: improved dual lattice attack. `https: // zenodo. org/ record/ 6412487`, 2022.

51\. Alexander May and Julian Nowakowski. Too many hints–when LLL breaks LWE. In *Advances in Cryptology – ASIACRYPT 2023*, pages 106–137. Springer, 2023.

52\. Daniele Micciancio and Oded Regev. Lattice-based cryptography. In DanielJ. Bernstein, Johannes Buchmann, and Erik Dahmen, editors, *Post-Quantum Cryptography*, pages 147–191. Springer Berlin Heidelberg, 2009.

53\. Phong Q. Nguyen and David Pointcheval. Analysis and improvements of NTRU encryption paddings. In Moti Yung, editor, *Advances in Cryptology – CRYPTO 2002*, pages 210–225. Springer, 2002.

54\. NIST. FIPS PUB 202: SHA-3 Standard: Permutation-based hash and extendable-output functions. Federal Information Processing Standards Publication 202, U.S. Department of Commerce, 2015.

55\. NIST. Status report on the second round of the nist post-quantum cryptography standardization process, 2020.

56\. NIST. Status report on the third round of the nist post-quantum cryptography standardization process, 2022.

57\. Tobias Oder, Tobias Schneider, Thomas Pöppelmann, and Tim Güneysu. Practical cca2-secure and masked ring-lwe implementation. *IACR Trans. Cryptogr. Hardw. Embed. Syst.*, 2018(1):142–174, 2018.

58\. Jiaxin Pan, Benedikt Wagner, and Runzhi Zeng. Lattice-based authenticated key exchange with tight security. In Helena Handschuh and Anna Lysyanskaya, editors, *Advances in Cryptology - CRYPTO 2023 - 43rd Annual International Cryptology Conference, CRYPTO 2023, Santa Barbara, CA, USA, August 20-24, 2023, Proceedings, Part V*, volume 14085 of *Lecture Notes in Computer Science*, pages 616–647. Springer, 2023.

59\. Jiaxin Pan, Benedikt Wagner, and Runzhi Zeng. Tighter security for generic authenticated key exchange in the QROM. In Jian Guo and Ron Steinfeld, editors, *Advances in Cryptology - ASIACRYPT 2023 - 29th International Conference on the Theory and Application of Cryptology and Information Security, Guangzhou, China, December 4-8, 2023, Proceedings, Part IV*, volume 14441 of *Lecture Notes in Computer Science*, pages 401–433. Springer, 2023.

60\. Chris Peikert. An efficient and parallel gaussian sampler for lattices. In Tal Rabin, editor, *Advances in Cryptology – CRYPTO 2010*, volume 6223 of *LNCS*, pages 80–97. Springer, 2010.

61\. Alice Pellet-Mary and Damien Stehlé. On the hardness of the NTRU problem. In Mehdi Tibouchi and Huaxiong Wang, editors, *Advances in Cryptology – ASIACRYPT 2021*, pages 3–35. Springer, 2021.

62\. Amaury Pouly and Yixin Shen. Provable dual attacks on?learning with?errors. In Marc Joye and Gregor Leander, editors, *Advances in Cryptology – EUROCRYPT 2024*, pages 256–285, Cham, 2024. Springer Nature Switzerland.

63\. Oded Regev. On lattices, learning with errors, random linear codes, and cryptography. In *STOC 2005*, pages 84–93. ACM, 2005.

<!-- PDF page 66 -->

64\. Tobias Schneider, Clara Paglialonga, Tobias Oder, and Tim Güneysu. Efficiently masking binomial sampling at arbitrary orders for lattice-based crypto. In Dongdai Lin and Kazue Sako, editors, *Public-Key Cryptography - PKC 2019 - 22nd IACR International Conference on Practice and Theory of Public-Key Cryptography, Beijing, China, April 14-17, 2019, Proceedings, Part II*, Lecture Notes in Computer Science, pages 534–564. Springer, 2019.

65\. Damien Stehlé and Ron Steinfeld. Making NTRU as secure as worst-case problems over ideal lattices. In Kenneth Paterson, editor, *Advances in Cryptology – EUROCRYPT 2011*, volume 6632 of *LNCS*, pages 27–47. Springer, 2011.

66\. Damien Stehlé, Ron Steinfeld, Keisuke Tanaka, and Keita Xagawa. Efficient public key encryption based on ideal lattices. In Mitsuru Matsui, editor, *Advances in Cryptology – ASIACRYPT 2009*, volume 5912 of *LNCS*, pages 617–635. Springer, 2009.

67\. Dominique Unruh. Revocable quantum timed-release encryption. *J. ACM*, 62(6):49:1–49:76, 2015.

68\. Roman Vershynin. Introduction to the non-asymptotic analysis of random matrices. In Yonina C. Eldar and Gitta Kutyniok, editors, *Compressed Sensing: Theory and Applications*, pages 210–268. Cambridge University Press, 2012.

69\. Haiyang Xue, Man Ho Au, Rupeng Yang, Bei Liang, and Haodong Jiang. Compact authenticated key exchange in the quantum random oracle model. Cryptology ePrint Archive, Paper 2020/1282, 2020.

70\. Haiyang Xue, Xianhui Lu, Bao Li, Bei Liang, and Jingnan He. Understanding and constructing AKE via double-key key encapsulation mechanism. In Thomas Peyrin and Steven D. Galbraith, editors, *Advances in Cryptology - ASIACRYPT 2018 - 24th International Conference on the Theory and Application of Cryptology and Information Security, Brisbane, QLD, Australia, December 2-6, 2018, Proceedings, Part II*, volume 11273 of *Lecture Notes in Computer Science*, pages 158–189. Springer, 2018.

71\. Jiang Zhang, Dengguo Feng, and Di Yan. NEV: Faster and smaller NTRU encryption using vector decoding. In Jian Guo and Ron Steinfeld, editors, *Advances in Cryptology – ASIACRYPT 2023*, pages 157–189. Springer Nature Singapore, 2023.

72\. Jiang Zhang, Yu Yu, Shuqin Fan, Zhenfeng Zhang, and Kang Yang. Tweaking the asymmetry of asymmetric-key cryptography on lattices: Kems and signatures of smaller sizes. In Aggelos Kiayias, Markulf Kohlweiss, Petros Wallden, and Vassilis Zikas, editors, *PKC 2020*, pages 37–65. Springer, 2020.

73\. Yiming Zhu, Zhen Liu, and Yanbin Pan. When NTT meets karatsuba: Preprocess-then-NTT technique revisited. In Debin Gao, Qi Li, Xiaohong Guan, and Xiaofeng Liao, editors, *Information and Communications Security*, pages 249–264. Springer, 2021.

<!-- PDF page 67 -->

## Appendix A

### A.1 Proof of Lemma 4

*Proof.* To prove this lemma, we introduce a sequence of games \(\mathbf{G_0^{\mathit{b}}}\) to \(\mathbf{G_8^{\mathit{b}}}\) (\(b \in \{0, 1\}\)) as shown in Fig. 9. In these games, \(\mathsf{H}_{\mathsf{init}}\), \(\mathsf{H}_{\mathsf{resp}}\), \(\mathsf{G}\), and \(\mathsf{H}\) are random oraces, and the adversary \(\mathcal{A}\) can also query a set of oracles \(\mathcal{O}_{\mathrm{AKE}} = \{\mathsf{EST}, \mathsf{INIT}, \mathsf{DER}_{\mathsf{resp}}, \mathsf{DER}_{\mathsf{init}}, \mathsf{REVEAL}, \mathsf{REV\text{-}STATE}, \mathsf{CORRUPT}, \mathsf{TEST}\}\).

**Game \(\mathbf{G_0^{\mathit{b}}}\):** This game is the same as \(\mathsf{KeyIND}_{\mathit{\Pi}_{\mathrm{AKE}}}^{\mathcal{A},b}\) (Fig. 4), except that it additionally checks whether \(\mathfrak{M}(\mathsf{sID}^*) \neq \varnothing\) and \(\neg\mathsf{st}\) occurs, and directly returns 0 if this check fails. Thus,

\[
\Pr\left[1 \leftarrow \mathbf{G_0^{\mathit{b}}}\right] = \Pr\left[1 \leftarrow \mathsf{KeyIND}_{\mathit{\Pi}_{\mathrm{AKE}}}^{\mathcal{A},b} \wedge \mathfrak{M}(\mathsf{sID}^*) \neq \varnothing \wedge \neg\mathsf{st}\right]. \tag{23}
\]

**Game \(\mathbf{G_1^{\mathit{b}}}\):** Based on game \(\mathbf{G_0^{\mathit{b}}}\), this game also checks whether \(\lvert\mathfrak{M}(\mathsf{sID}^*)\rvert = 1\), and directly returns 0 if this check fails.

Let \(\mathsf{Bad}_{\mathfrak{M}}\) denote the event that \(\lvert\mathfrak{M}(\mathsf{sID}^*)\rvert > 1\). If \(\mathsf{Bad}_{\mathfrak{M}}\) does not occur, the number of elements of the set \(\mathfrak{M}(\mathsf{sID}^*)\) is at most 1 throughout the execution, which implies games \(\mathbf{G_0^{\mathit{b}}}\) and \(\mathbf{G_1^{\mathit{b}}}\) are equivalent. We next analyze the probability of \(\mathsf{Bad}_{\mathfrak{M}}\) according to the role of \(\mathsf{sID}^*\).

- If \(\mathsf{role}[\mathsf{sID}^*] = \mathsf{initiator}\), by the definition of the matching session (Definition 9), \(\mathsf{Bad}_{\mathfrak{M}}\) occuring implies that the adversary \(\mathcal{A}\) has performed the following operations:
  - \(\mathcal{A}\) establishes a new session \(\mathsf{sID}'\), which is different from another session \(\mathsf{sID}\) contained in the set \(\mathfrak{M}(\mathsf{sID}^*)\). Here \(\mathsf{role}[\mathsf{sID}] = \mathsf{responder}\), \(\mathsf{rece}[\mathsf{sID}] = \mathsf{sent}[\mathsf{sID}^*]\), \(\mathsf{sent}[\mathsf{sID}] = \mathsf{rece}[\mathsf{sID}^*]\), and \(\mathsf{sent}[\mathsf{sID}] = (c_i, \widetilde{c})\) is generated by querying \(\mathsf{DER}_{\mathsf{resp}}\). Then, \(\mathcal{A}\) queries \(\mathsf{DER}_{\mathsf{resp}}\) with \((\mathsf{sID}', \mathsf{sent}[\mathsf{sID}^*])\) to label \(\mathsf{sID}'\) as the responder session, and finally obtains the return value \((c_i', \widetilde{c}')\) equals to \(\mathsf{sent}[\mathsf{sID}](= (c_i, \widetilde{c}))\).

  During this process, the oracle \(\mathsf{DER}_{\mathsf{resp}}\) always generates and outputs two ciphertexts of \(\mathit{\Pi}_{\mathrm{PKE}}\) and \(\mathit{\Pi}_{\mathrm{KEM}}\) honestly. Hence, the probability that \(\mathsf{DER}_{\mathsf{resp}}\) produces the same output is bounded by \(\gamma(\mathit{\Pi}_{\mathrm{PKE}}.\mathsf{Enc}) \cdot \gamma(\mathit{\Pi}_{\mathrm{KEM}}.\mathsf{Encap})\), where \(\gamma(\mathit{\Pi}_{\mathrm{PKE}}.\mathsf{Enc})\) is the encry-collision probability of \(\mathit{\Pi}_{\mathrm{PKE}}\), and \(\gamma(\mathit{\Pi}_{\mathrm{KEM}}.\mathsf{Encap})\) is the encap-collision probability of \(\mathit{\Pi}_{\mathrm{KEM}}\) (Definition 1, 5). Since \(\mathcal{A}\) can establish at most \(S-1\) sessions apart from the test session, the probability that \(\mathsf{Bad}_{\mathfrak{M}}\) occurs under \(\mathsf{role}[\mathsf{sID}^*] = \mathsf{initiator}\) is at most \((S-1) \cdot \gamma(\mathit{\Pi}_{\mathrm{PKE}}.\mathsf{Enc}) \cdot \gamma(\mathit{\Pi}_{\mathrm{KEM}}.\mathsf{Encap})\).
- If \(\mathsf{role}[\mathsf{sID}^*] = \mathsf{responder}\), by the definition of the matching session (Definition 9), \(\mathsf{Bad}_{\mathfrak{M}}\) occuring implies that \(\mathcal{A}\) has performed the following operations: \(\mathcal{A}\) establishes a new session \(\mathsf{sID}'\), which is different from another session \(\mathsf{sID}\) contained in the set \(\mathfrak{M}(\mathsf{sID}^*)\); then \(\mathcal{A}\) queries \(\mathsf{INIT}\) with \(\mathsf{sID}'\) to label \(\mathsf{sID}'\) as the initiator session, and finally obtains the return value \((c_j', \widetilde{pk}')\) equals to \(\mathsf{sent}[\mathsf{sID}](= (c_j, \widetilde{pk}))\), where \(\mathsf{sent}[\mathsf{sID}]\) is also gnerated by querying \(\mathsf{INIT}\). During this process, the oracle \(\mathsf{INIT}\) always generates a ciphertext of \(\mathit{\Pi}_{\mathrm{PKE}}\) and a public key of \(\mathit{\Pi}_{\mathrm{KEM}}\) honestly. Hence, the probability that \(\mathsf{INIT}\) produces the same output is bounded

<!-- PDF page 68 -->

**GAMES \(\mathbf{G_0^{\mathit{b}}}\text{-}\mathbf{G_8^{\mathit{b}}}\)** &emsp; \((b \in \{0, 1\})\)

1, \(cnt := 0\), \(\mathsf{sID}^* := 0\) \
2, \(\mathsf{H}_{\mathsf{init}}, \mathsf{H}_{\mathsf{resp}}, \mathsf{H} \xleftarrow{\$} \mathrm{Fcs}[\{0,1\}^*, \mathcal{K}]\), \(\mathsf{G} \xleftarrow{\$} \mathrm{Fcs}[\mathcal{M}, \mathcal{R}]\) \
&emsp;\(s_{\mathsf{init}}, s_{\mathsf{resp}} \xleftarrow{\$} \{1, \ldots, S\}\) //\(\mathbf{G_2^{\mathit{b}}}\text{-}\mathbf{G_8^{\mathit{b}}}\) \
&emsp;\(i^*, j^* \xleftarrow{\$} \{1, \ldots, N\}\) //\(\mathbf{G_2^{\mathit{b}}}\text{-}\mathbf{G_8^{\mathit{b}}}\) \
&emsp;\(r^* \xleftarrow{\$} \mathcal{K}\) //\(\mathbf{G_6^{\mathit{b}}}\) \
3, **for** \(i \in \{1, \ldots, N\}\) \
&emsp;\((pk_i, sk_i) \leftarrow \mathit{\Pi}_{\mathrm{PKE}}.\mathsf{KeyGen}\), \(s_i \xleftarrow{\$} \mathcal{M}\) \
&emsp;\(sk_i' := (sk_i, s_i)\), \(crp[i] := \textbf{false}\) \
&emsp;**end for** \
&emsp;**run** \(\mathsf{Session}(i^*, j^*)\) //\(\mathbf{G_3^{\mathit{b}}}\) \
4, \(b' \leftarrow \mathcal{A}^{\mathcal{O}_{\mathrm{AKE}}, \mathsf{H}_{\mathsf{init}}, \mathsf{H}_{\mathsf{resp}}, \mathsf{G}, \mathsf{H}}(pk_1, \ldots, pk_N)\) \
5, **if** \(\mathsf{sID}^*\) is not fresh, **return** 0 \
&emsp;**if** \(\mathfrak{M}(\mathsf{sID}^*) = \varnothing \vee stRev[\mathsf{sID}^*] = \) **ture**, **return** 0 //\(\mathbf{G_0^{\mathit{b}}}\text{-}\mathbf{G_8^{\mathit{b}}}\) \
&emsp;**if** \(\lvert\mathfrak{M}(\mathsf{sID}^*)\rvert \neq 1\), **return** 0 //\(\mathbf{G_1^{\mathit{b}}}\text{-}\mathbf{G_8^{\mathit{b}}}\) \
&emsp;**if** \(\mathsf{role}[s_{\mathsf{init}}] \neq \mathsf{initiator} \vee \mathsf{role}[s_{\mathsf{resp}}] \neq \mathsf{responder}\) //\(\mathbf{G_2^{\mathit{b}}}\text{-}\mathbf{G_8^{\mathit{b}}}\) \
&emsp;&emsp;\(\vee\ \{s_{\mathsf{init}}, s_{\mathsf{resp}}\} \neq \{\mathsf{sID}^*\} \cup \mathfrak{M}(\mathsf{sID}^*)\) \
&emsp;&emsp;\(\vee\ (i^*, j^*) \neq (\mathsf{holder}[s_{\mathsf{init}}], \mathsf{peer}[s_{\mathsf{init}}])\) \
&emsp;&emsp;**return** 0 \
6, **return** \(b'\) //\(\mathbf{G_2^{\mathit{b}}}\text{-}\mathbf{G_8^{\mathit{b}}}\)

**\(\mathsf{Session}(i^*, j^*)\)** //\(\mathbf{G_5^{\mathit{b}}}\text{-}\mathbf{G_8^{\mathit{b}}}\)

1, \(m_{j^*} \xleftarrow{\$} \mathcal{M}\), \(c_{j^*} := \mathit{\Pi}_{\mathrm{PKE}}.\mathsf{Enc}(pk_{j^*}, m_{j^*}; \mathsf{G}(m_{j^*}))\) \
&emsp;\((\widetilde{pk^*}, \widetilde{sk^*}) \leftarrow \mathit{\Pi}_{\mathrm{KEM}}.\mathsf{KeyGen}\), \(\widetilde{M} := (\widetilde{pk^*}, c_{j^*})\) \
2, \(m_{i^*} \xleftarrow{\$} \mathcal{M}\), \(c_{i^*} := \mathit{\Pi}_{\mathrm{PKE}}.\mathsf{Enc}(pk_{i^*}, m_{i^*}; \mathsf{G}(m_{i^*}))\) \
&emsp;\((\widetilde{c^*}, K^*) \leftarrow \mathit{\Pi}_{\mathrm{KEM}}.\mathsf{Encap}(\widetilde{pk^*})\), \(\widetilde{M}' := (c_{i^*}, \widetilde{c^*})\) \
3, \(K_{\mathsf{resp}} := \mathsf{H}(m_{i^*}, m_{j^*}, K^*, i^*, j^*, \widetilde{M}, \widetilde{M}')\) //\(\mathbf{G_5^{\mathit{b}}}\) \
&emsp;\(K_{\mathsf{init}} := \mathsf{H}(m_{i^*}, m_{j^*}, K^*, i^*, j^*, \widetilde{M}, \widetilde{M}')\) //\(\mathbf{G_5^{\mathit{b}}}\) \
&emsp;\(K_{\mathsf{resp}} = K_{\mathsf{init}} := r^*\) //\(\mathbf{G_6^{\mathit{b}}}\text{-}\mathbf{G_7^{\mathit{b}}}\) \
&emsp;\(K_{\mathsf{resp}} = K_{\mathsf{init}} := 0\) //\(\mathbf{G_8^{\mathit{b}}}\)

**\(\mathsf{DER}_{\mathsf{resp}}(\mathsf{sID}, M)\)**

1, **if** \(\mathsf{holder}[\mathsf{sID}] = \perp \vee \mathsf{sKey}[\mathsf{sID}] \neq \perp\) \
&emsp;\(\vee\ \mathsf{role}[\mathsf{sID}] = \mathsf{initiator}\), **return** \(\perp\) \
2, \(\mathsf{role}[\mathsf{sID}] := \mathsf{responder}\) \
3, **if** \(\mathsf{sID} = s_{\mathsf{resp}} \wedge M = \widetilde{M}\) //\(\mathbf{G_3^{\mathit{b}}}\text{-}\mathbf{G_8^{\mathit{b}}}\) \
&emsp;\(\mathsf{sKey}[s_{\mathsf{resp}}] := K_{\mathsf{resp}}\) //\(\mathbf{G_3^{\mathit{b}}}\text{-}\mathbf{G_8^{\mathit{b}}}\) \
&emsp;\((\mathsf{sent}[s_{\mathsf{resp}}], \mathsf{rece}[s_{\mathsf{resp}}]) := (\widetilde{M}', \widetilde{M})\) //\(\mathbf{G_3^{\mathit{b}}}\text{-}\mathbf{G_8^{\mathit{b}}}\) \
&emsp;**return** \(\widetilde{M}'\) //\(\mathbf{G_3^{\mathit{b}}}\text{-}\mathbf{G_8^{\mathit{b}}}\) \
**else** \
&emsp;\((j, i) := (\mathsf{holder}[\mathsf{sID}], \mathsf{peer}[\mathsf{sID}])\) \
&emsp;\((M', K) \leftarrow \mathsf{GC\text{-}AKE}.\mathsf{Der}_{\mathsf{resp}}(sk_j, pk_i, M)\) \
&emsp;\(\mathsf{sKey}[\mathsf{sID}] := K\) \
&emsp;\((\mathsf{sent}[\mathsf{sID}], \mathsf{rece}[\mathsf{sID}]) := (M', M)\), **return** \(M'\)

**\(\mathsf{Session}(i^*, j^*)\)** //\(\mathbf{G_3^{\mathit{b}}}\text{-}\mathbf{G_4^{\mathit{b}}}\)

1, \(m_{j^*} \xleftarrow{\$} \mathcal{M}\), \(c_{j^*} := \mathit{\Pi}_{\mathrm{PKE}}.\mathsf{Enc}(pk_{j^*}, m_{j^*}; \mathsf{G}(m_{j^*}))\) \
&emsp;\((\widetilde{pk^*}, \widetilde{sk^*}) \leftarrow \mathit{\Pi}_{\mathrm{KEM}}.\mathsf{KeyGen}\), \(\widetilde{M} := (\widetilde{pk^*}, c_{j^*})\) \
2, \(m_{i^*} \xleftarrow{\$} \mathcal{M}\), \(c_{i^*} := \mathit{\Pi}_{\mathrm{PKE}}.\mathsf{Enc}(pk_{i^*}, m_{i^*}; \mathsf{G}(m_{i^*}))\) \
&emsp;\((\widetilde{c^*}, K^*) \leftarrow \mathit{\Pi}_{\mathrm{KEM}}.\mathsf{Encap}(\widetilde{pk^*})\), \(\widetilde{M}' := (c_{i^*}, \widetilde{c^*})\) \
&emsp;\(m_{j^*}' := \mathit{\Pi}_{\mathrm{PKE}}.\mathsf{Dec}(sk_{j^*}, c_{j^*})\) \
&emsp;**if** \(c_{j^*} \neq \mathit{\Pi}_{\mathrm{PKE}}.\mathsf{Enc}(pk_{j^*}, m_{j^*}'; \mathsf{G}(m_{j^*}'))\) \
&emsp;&emsp;\(K_{\mathsf{resp}} := \mathsf{H}_{\mathsf{resp}}(s_{j^*}, m_{i^*}, c_{j^*}, K^*, i^*, j^*, \widetilde{M}, \widetilde{M}')\) \
&emsp;\(K_{\mathsf{resp}} := \mathsf{H}(m_{i^*}, m_{j^*}', K^*, i^*, j^*, \widetilde{M}, \widetilde{M}')\) \
3, \(m_{i^*}' := \mathit{\Pi}_{\mathrm{PKE}}.\mathsf{Dec}(sk_{i^*}, c_{i^*})\) \
&emsp;\(K' := \mathit{\Pi}_{\mathrm{KEM}}.\mathsf{Decap}(\widetilde{sk^*}, \widetilde{c^*})\) \
&emsp;**if** \(c_{i^*} \neq \mathit{\Pi}_{\mathrm{PKE}}.\mathsf{Enc}(pk_{i^*}, m_{i^*}'; \mathsf{G}(m_{i^*}')) \vee K' = \perp\) \
&emsp;&emsp;\(K_{\mathsf{init}} := \mathsf{H}_{\mathsf{init}}(s_{i^*}, c_{i^*}, m_{j^*}, \widetilde{c^*}, i^*, j^*, \widetilde{M}, \widetilde{M}')\) \
&emsp;\(K_{\mathsf{init}} := \mathsf{H}(m_{i^*}', m_{j^*}, K', i^*, j^*, \widetilde{M}, \widetilde{M}')\)

**\(\mathsf{INIT}(\mathsf{sID})\)**

1, **if** \(\mathsf{holder}[\mathsf{sID}] = \perp \vee \mathsf{sent}[\mathsf{sID}] \neq \perp\), **return** \(\perp\) \
2, \(\mathsf{role}[\mathsf{sID}] := \mathsf{initiator}\) \
3, **if** \(\mathsf{sID} = s_{\mathsf{init}}\) //\(\mathbf{G_3^{\mathit{b}}}\text{-}\mathbf{G_8^{\mathit{b}}}\) \
&emsp;\((\mathsf{sent}[s_{\mathsf{init}}], \mathsf{st}[s_{\mathsf{init}}]) := (\widetilde{M}, (\widetilde{M}, \widetilde{sk^*}, m_{j^*}))\) //\(\mathbf{G_3^{\mathit{b}}}\) \
&emsp;\((\mathsf{sent}[s_{\mathsf{init}}], \mathsf{st}[s_{\mathsf{init}}]) := (\widetilde{M}, (\widetilde{M}, 0, m_{j^*}))\) //\(\mathbf{G_4^{\mathit{b}}}\text{-}\mathbf{G_8^{\mathit{b}}}\) \
&emsp;**return** \(\widetilde{M}\) \
**else** \
&emsp;\((i, j) := (\mathsf{holder}[\mathsf{sID}], \mathsf{peer}[\mathsf{sID}])\) \
&emsp;\((M, st) \leftarrow \mathsf{GC\text{-}AKE}.\mathsf{Init}(sk_i, pk_j)\) \
&emsp;\((\mathsf{sent}[\mathsf{sID}], \mathsf{st}[\mathsf{sID}]) := (M, st)\) \
&emsp;**return** \(M\)

**\(\mathsf{DER}_{\mathsf{init}}(\mathsf{sID}, M')\)**

1, **if** \(\mathsf{holder}[\mathsf{sID}] = \perp \vee \mathsf{st}[\mathsf{sID}] = \perp\) \
&emsp;&emsp;\(\vee\ \mathsf{sKey}[\mathsf{sID}] \neq \perp\); **return** \(\perp\) \
2, **if** \(\mathsf{sID} = s_{\mathsf{init}} \wedge M' = \widetilde{M}'\) //\(\mathbf{G_3^{\mathit{b}}}\text{-}\mathbf{G_8^{\mathit{b}}}\) \
&emsp;\(\mathsf{sKey}[s_{\mathsf{init}}] := K_{\mathsf{init}}\), \(\mathsf{rece}[s_{\mathsf{init}}] := \widetilde{M}'\) //\(\mathbf{G_3^{\mathit{b}}}\text{-}\mathbf{G_8^{\mathit{b}}}\) \
**else** \
&emsp;\((i, j) := (\mathsf{holder}[\mathsf{sID}], \mathsf{peer}[\mathsf{sID}])\) \
&emsp;\(\mathsf{sKey}[\mathsf{sID}] \leftarrow \mathsf{GC\text{-}AKE}.\mathsf{Der}_{\mathsf{init}}(sk_i, pk_j, M', \mathsf{st}[\mathsf{sID}])\) \
&emsp;\(\mathsf{rece}[\mathsf{sID}] := M'\)

**\(\mathsf{TEST}(\mathsf{sID})\)** //only one query

1, \(\mathsf{sID}^* := \mathsf{sID}\) //test session’s id \
2, **if** \(\mathsf{sKey}[\mathsf{sID}^*] = \perp\), **return** \(\perp\) \
3, \(K_0^* := \mathsf{sKey}[\mathsf{sID}^*]\), \(K_1^* \xleftarrow{\$} \mathcal{K}\) \
&emsp;\(K_0^* := r^*\), \(K_1^* \xleftarrow{\$} \mathcal{K}\) //\(\mathbf{G_7^{\mathit{b}}}-\mathbf{G_8^{\mathit{b}}}\) \
4, **return** \(K_b^*\)

**Fig. 9:** Games \(\mathbf{G_0^{\mathit{b}}}\) to \(\mathbf{G_8^{\mathit{b}}}\) used in the proof of Lemma 4. Here for brevity, we only list the oracles \(\mathsf{TEST}\), \(\mathsf{INIT}\), \(\mathsf{DER}_{\mathsf{resp}}\) and \(\mathsf{DER}_{\mathsf{init}}\) that need to be modified in our game sequence. The definitions of all other unlisted oracles are identical to those given in Fig. 4.

<!-- PDF page 69 -->

by \(\gamma(\mathit{\Pi}_{\mathrm{PKE}}.\mathsf{Enc}) \cdot \gamma(\mathit{\Pi}_{\mathrm{KEM}}.\mathsf{KeyGen})\), where \(\gamma(\mathit{\Pi}_{\mathrm{KEM}}.\mathsf{KeyGen})\) denotes the key-collision probability of \(\mathit{\Pi}_{\mathrm{KEM}}\) (Definition 5). Since \(\mathcal{A}\) can establish at most \(S-1\) sessions apart from the test session, the probability that \(\mathsf{Bad}_{\mathfrak{M}}\) occurs under \(\mathsf{role}[\mathsf{sID}^*] = \mathsf{responder}\) is at most \((S - 1) \cdot \gamma(\mathit{\Pi}_{\mathrm{PKE}}.\mathsf{Enc}) \cdot \gamma(\mathit{\Pi}_{\mathrm{KEM}}.\mathsf{KeyGen})\).

Combining the above analysis, we have

\[
\begin{aligned}
& \left\lvert \Pr\left[1 \leftarrow \mathbf{G_0^{\mathit{b}}}\right] - \Pr\left[1 \leftarrow \mathbf{G_1^{\mathit{b}}}\right] \right\rvert \\
\le{} & \Pr\left[\mathsf{Bad}_{\mathfrak{M}}\right] \\
={} & \Pr\left[\mathsf{Bad}_{\mathfrak{M}} \wedge \mathsf{role}[\mathsf{sID}^*] = \mathsf{initiator}\right] + \Pr\left[\mathsf{Bad}_{\mathfrak{M}} \wedge \mathsf{role}[\mathsf{sID}^*] = \mathsf{responder}\right] \\
\le{} & (S - 1) \cdot \gamma(\mathit{\Pi}_{\mathrm{PKE}}.\mathsf{Enc}) \cdot (\gamma(\mathit{\Pi}_{\mathrm{KEM}}.\mathsf{Encap}) + \gamma(\mathit{\Pi}_{\mathrm{KEM}}.\mathsf{KeyGen})).
\end{aligned}
\tag{24}
\]

**Game \(\mathbf{G_2^{\mathit{b}}}\):** This game is the same as \(\mathbf{G_1^{\mathit{b}}}\), except that at the very beginning, it uniformly samples two sessions \(s_{\mathsf{init}}\), \(s_{\mathsf{resp}}\) from \(\{1, \ldots, S\}\) and two indexs \(i^*\), \(j^*\) form \(\{1, \ldots, N\}\), and checks whether \(\mathsf{role}[s_{\mathsf{init}}] = \mathsf{initiator}\), \(\mathsf{role}[s_{\mathsf{resp}}] = \mathsf{responder}\), \(\{s_{\mathsf{init}}, s_{\mathsf{resp}}\} = \{\mathsf{sID}^*\} \cup \mathfrak{M}(\mathsf{sID}^*)\), and \((i^*, j^*) = (\mathsf{holder}[s_{\mathsf{init}}], \mathsf{peer}[s_{\mathsf{init}}])\) at the end. If such check fails, game \(\mathbf{G_2^{\mathit{b}}}\) directly returns 0.

In game \(\mathbf{G_1^{\mathit{b}}}\), the additional check \(\mathfrak{M}(\mathsf{sID}^*) \neq \varnothing \wedge \lvert\mathfrak{M}(\mathsf{sID}^*)\rvert = 1\) ensures that the set \(\mathfrak{M}(\mathsf{sID}^*)\) contains exactly one session, which we denote by \(\mathsf{msID}^*\). Since \(\mathsf{msID}^*\) is the matching session of \(\mathsf{sID}^*\), the roles of \(\mathsf{sID}^*\) and \(\mathsf{msID}^*\) must be one \(\mathsf{initiator}\) and the other \(\mathsf{responder}\). With this observation, in game \(\mathbf{G_2^{\mathit{b}}}\), we make a random guess at the beginning of the game, hoping to directly obtain \(\mathsf{sID}^*\) and \(\mathsf{msID}^*\) (i.e., the \(s_{\mathsf{init}}\) and \(s_{\mathsf{resp}}\)). In addition, we also guess that the holder and peer of session \(s_{\mathsf{init}}\) are \(i^*\) and \(j^*\), respectively. These guessing steps are necessary; with it, we can embed the challenge ciphertext of \(\mathit{\Pi}_{\mathrm{KEM}}\) into the key negotiation process between \(s_{\mathsf{init}}\) and \(s_{\mathsf{resp}}\). As for the difference between games \(\mathbf{G_1^{\mathit{b}}}\) and \(\mathbf{G_2^{\mathit{b}}}\), we have

\[
\Pr\left[1 \leftarrow \mathbf{G_1^{\mathit{b}}}\right] = S^2 N^2 \cdot \Pr\left[1 \leftarrow \mathbf{G_2^{\mathit{b}}}\right]. \tag{25}
\]

**Game \(\mathbf{G_3^{\mathit{b}}}\):** This game is the same as \(\mathbf{G_2^{\mathit{b}}}\), except that it introduces a new procedure \(\mathsf{Session}(i^*, j^*)\) and modifies the computations of \(\mathsf{INIT}\), \(\mathsf{DER}_{\mathsf{resp}}\) and \(\mathsf{DER}_{\mathsf{init}}\) according to the internal random values used by \(\mathsf{Session}(i^*, j^*)\), as detailed below:

- \(\mathsf{Session}(i^*, j^*)\) honestly simulates the key negotiation process between users \(\mathsf{P}_{i^*}\) and \(\mathsf{P}_{j^*}\). Here, \(\mathsf{P}_{i^*}\) acts as the initiator; it generates the ephemeral key pair \((\widetilde{pk}^*, \widetilde{sk}^*)\) of \(\mathit{\Pi}_{\mathrm{KEM}}\) and returns \(\widetilde{M} := (\widetilde{pk}^*, c_{j^*})\) to \(\mathsf{P}_{j^*}\). As the responder, \(\mathsf{P}_{j^*}\) generates the key \(K_{\mathsf{resp}}\) after receiving \(\widetilde{M}\) and sends back \(\widetilde{M}' := (c_{i^*}, \widetilde{c}^*)\) to \(\mathsf{P}_{i^*}\). Finally, \(\mathsf{P}_{i^*}\) derives its session key \(K_{\mathsf{init}}\).
- For \(\mathsf{INIT}\), if the input is \(s_{\mathsf{init}}\), it sets \((\mathsf{sent}[s_{\mathsf{init}}], \mathsf{st}[s_{\mathsf{init}}]) := (\widetilde{M}, (\widetilde{M}, \widetilde{sk}^*, m_{j^*}))\) and returns \(\widetilde{M}\). For \(\mathsf{DER}_{\mathsf{init}}\), if the input is \((s_{\mathsf{init}}, \widetilde{M}')\), it sets \(\mathsf{sKey}[s_{\mathsf{init}}] := K_{\mathsf{init}}\) and \(\mathsf{rece}[s_{\mathsf{init}}] := \widetilde{M}'\).
- For \(\mathsf{DER}_{\mathsf{resp}}\), if the input is \((s_{\mathsf{resp}}, \widetilde{M})\), it sets \(\mathsf{sKey}[s_{\mathsf{resp}}] := K_{\mathsf{resp}}\), \((\mathsf{sent}[s_{\mathsf{resp}}], \mathsf{rece}[s_{\mathsf{resp}}]) := (\widetilde{M}', \widetilde{M})\), and then returns \(\widetilde{M}'\).

For all remaining inputs, \(\mathsf{INIT}\), \(\mathsf{DER}_{\mathsf{resp}}\) and \(\mathsf{DER}_{\mathsf{init}}\) perform their computations in accordance with the specifications given in Fig. 4.

<!-- PDF page 70 -->

In game \(\mathbf{G_3^{\mathit{b}}}\), we actually simulate the key negotiation process between \(s_{\mathsf{init}}\) and \(s_{\mathsf{resp}}\) in advance by executing \(\mathsf{Session}(i^*, j^*)\). We then perform checks on the inputs of \(\mathsf{INIT}\), \(\mathsf{DER}_{\mathsf{resp}}\) and \(\mathsf{DER}_{\mathsf{init}}\), and insert certain random values generated during this simulated negotiation into the lists \(\mathsf{sKey}\), \(\mathsf{sent}\), \(\mathsf{rece}\), and \(\mathsf{st}\). Since outputting 1 in both \(\mathbf{G_2^{\mathit{b}}}\) and \(\mathbf{G_3^{\mathit{b}}}\) guarantees \(\{s_{\mathsf{init}}, s_{\mathsf{resp}}\} = \{\mathsf{sID}^*\} \cup \mathfrak{M}(\mathsf{sID}^*)\) and \((i^*, j^*) = (\mathsf{holder}[s_{\mathsf{init}}], \mathsf{peer}[s_{\mathsf{init}}])\), the key negotiation process of the test session \(\mathsf{sID}^*\) in \(\mathbf{G_2^{\mathit{b}}}\) is equivalent to that simulated by \(\mathsf{Session}(i^*, j^*)\) in \(\mathbf{G_3^{\mathit{b}}}\). Meanwhile, \(\mathbf{G_3^{\mathit{b}}}\) appropriately inserts corresponding random values into the lists \(\mathsf{sKey}\), \(\mathsf{sent}\), \(\mathsf{rece}\), and \(\mathsf{st}\). Hence, the modifications introduced in \(\mathbf{G_3^{\mathit{b}}}\) relative to \(\mathbf{G_2^{\mathit{b}}}\) do not change the adversary’s view under the condition that the game outputs 1, and thus,

\[
\Pr\left[1 \leftarrow \mathbf{G_2^{\mathit{b}}}\right] = \Pr\left[1 \leftarrow \mathbf{G_3^{\mathit{b}}}\right]. \tag{26}
\]

**Game \(\mathbf{G_4^{\mathit{b}}}\):** In this game, when the oracle \(\mathsf{INIT}\) is queried with \(s_{\mathsf{init}}\), the \(\mathsf{st}[s_{\mathsf{init}}]\) is set as \((\widetilde{M}, 0, m_{j^*})\), rather than \((\widetilde{M}, \widetilde{sk}^*, m_{j^*})\). Since in **Case 1** the event \(\mathsf{st}\) does not occur, the adversary \(\mathcal{A}\) never queries \(\mathsf{REVEAL\text{-}STATE}\) with \(s_{\mathsf{init}}\) to get the internal state \(\mathsf{st}[s_{\mathsf{init}}]\) if the game finally outputs 1, and thus \(\mathcal{A}\) cannot detect our modification to \(\mathsf{st}[s_{\mathsf{init}}]\). Therefore, we have

\[
\Pr\left[1 \leftarrow \mathbf{G_3^{\mathit{b}}}\right] = \Pr\left[1 \leftarrow \mathbf{G_4^{\mathit{b}}}\right]. \tag{27}
\]

**Game \(\mathbf{G_5^{\mathit{b}}}\):** This game is the same as \(\mathbf{G_4^{\mathit{b}}}\), except that in \(\mathsf{Session}(i^*, j^*)\), it no longer perfroming decryption on \(c_{j^*}\) and \(c_{i^*}\) as well as decapsulation on \(\widetilde{c}^*\), and directly set \(K_{\mathsf{resp}} = K_{\mathsf{init}} := \mathsf{H}(m_{i^*}, m_{j^*}, K^*, i^*, j^*, \widetilde{M}, \widetilde{M}')\). Notice that if the decryptions of \(c_{j^*}\) and \(c_{i^*}\) and the decapsulation of \(\widetilde{c}^*\) all succeed without errors, that is, decrypting \(c_{j^*}\) (resp. \(c_{i^*}\)) yields \(m_{j^*}\) (resp. \(m_{i^*}\)) and decapsulating \(\widetilde{c}^*\) yields \(K^*\), then games \(\mathbf{G_4^{\mathit{b}}}\) and \(\mathbf{G_5^{\mathit{b}}}\) are equivalent. Hence, we have

\[
\begin{aligned}
& \left\lvert \Pr\left[1 \leftarrow \mathbf{G_4^{\mathit{b}}}\right] - \Pr\left[1 \leftarrow \mathbf{G_5^{\mathit{b}}}\right] \right\rvert \\
\le{} & 2 \cdot \mathop{\mathbb{E}}_{\substack{(pk,sk) \leftarrow \mathit{\Pi}_{\mathrm{PKE}}.\mathsf{KeyGen} \\ \mathsf{G} \xleftarrow{\$} \mathrm{Fcs}[\mathcal{M},\mathcal{R}]}} \left[ \Pr_{m \xleftarrow{\$} \mathcal{M}} \left[ \begin{matrix} \mathit{\Pi}_{\mathrm{PKE}}.\mathsf{Dec}(sk, c) \neq m, \\ c = \mathit{\Pi}_{\mathrm{PKE}}.\mathsf{Enc}(pk, m; \mathsf{G}(m)) \end{matrix} \right] \right] \\
& + \mathop{\mathbb{E}}_{(pk,sk) \leftarrow \mathit{\Pi}_{\mathrm{KEM}}.\mathsf{KeyGen}} \Pr\left[ \begin{matrix} \mathit{\Pi}_{\mathrm{KEM}}.\mathsf{Decap}(sk, c) \neq K, \\ (c, K) \leftarrow \mathit{\Pi}_{\mathrm{KEM}}.\mathsf{Encap}(pk) \end{matrix} \right] \\
\le{} & 2 \cdot \delta_{\mathrm{P}} + \delta_{\mathrm{K}}.
\end{aligned}
\tag{28}
\]

**Game \(\mathbf{G_6^{\mathit{b}}}\):** This game is the same as \(\mathbf{G_5^{\mathit{b}}}\), except that in \(\mathsf{Session}(i^*, j^*)\), it directly set \(K_{\mathsf{resp}} = K_{\mathsf{init}} := r^*\). where \(r^*\) is a fresh uniformly random value in \(\mathcal{K}\) sampled at the game begining.

Based on the basic rules of the random oracle, games \(\mathbf{G_5^{\mathit{b}}}\) and \(\mathbf{G_6^{\mathit{b}}}\) are equivalent as long as \(\mathsf{H}\) is never queried with \((\ast, \ast, K^*, \cdots)\) during the running of the adversary \(\mathcal{A}\). Hence, by defining the event

\[
\mathsf{Bad}_{K^*}^{b}\text{: } \textit{During the running of } \mathcal{A}, \mathsf{H} \textit{ is ever queried with } (\ast, \ast, K^*, \cdots),
\]

<!-- PDF page 71 -->

where \(b \in \{0, 1\}\) indicates whether the oracle \(\mathsf{TEST}\) returns \(K_0^*\) or \(K_1^*\), we have

\[
\left\lvert \Pr\left[1 \leftarrow \mathbf{G}_5^b\right] - \Pr\left[1 \leftarrow \mathbf{G}_6^b\right] \right\rvert \le \Pr\left[\mathsf{Bad}^b_{K^*}\right] .
\tag{29}
\]

As for the \(\Pr[\mathsf{Bad}^b_{K^*}]\), we first construt a OW-CPA adversary \(\mathcal{B}_b\) (\(b \in \{0, 1\}\)) against \(\Pi_{\mathrm{KEM}}\) as follows, and then bound \(\Pr[\mathsf{Bad}^b_{K^*}]\) by using \(\mathcal{B}_b\)'s advantage.

- The input of \(\mathcal{B}_b\) is \((\widetilde{pk}^*, \widetilde{c}^*)\), where \(\widetilde{pk}^*\) is the public key and \(\widetilde{c}^*\) is the challenge ciphertext.
- \(\mathcal{B}_b\) runs game \(\mathbf{G}_6^b\), simulates the random oracles \(\mathsf{H}_{\mathsf{init}}\), \(\mathsf{H}_{\mathsf{resp}}\), \(\mathsf{G}\), and \(\mathsf{H}\) on-th-fly by using the record list \(\mathsf{L}_{\mathsf{I}}\), \(\mathsf{L}_{\mathsf{R}}\), \(\mathsf{L}_{\mathsf{G}}\), and \(\mathsf{L}_{\mathsf{H}}\), respectively.
- When running \(\mathsf{Session}(i^*, j^*)\), \(\mathcal{B}_b\) replaces the \((\widetilde{pk}^*, \widetilde{c}^*)\) generated there by its own input.
- After \(\mathcal{A}\) returns its output \(b'\), \(\mathcal{B}_b\) uniformly samples an element from \(\mathsf{L}_{\mathsf{H}}\), which we denote as \((*, *, K, \cdots)\), and then returns \(K\) as its final output.

We stress that although \(\mathcal{B}_b\) dose not have the secret key \(\widetilde{sk}^*\) corresponding to \(\widetilde{pk}^*\), it can still run game \(\mathbf{G}_6^b\) normally, as the computations of \(\mathsf{Session}(i^*, j^*)\) and \(\mathsf{DER}_{\mathsf{init}}\) in game \(\mathbf{G}_6^b\) no longer require \(\widetilde{sk}^*\). Obviously, for any \(b \in \{0, 1\}\), the running time of \(\mathcal{B}_b\) is roughly the same as those of \(\mathcal{A}\), and \(\mathsf{Bad}^b_{K^*}\) occurring implies that \(\mathcal{B}_b\) has an advantage at least \(1/q_{\mathsf{H}}\) to successfully guess the key \(K^*\) encapsulated by \(\widetilde{c}^*\). Thus,

\[
\Pr\left[\mathsf{Bad}^b_{K^*}\right] \le q_{\mathsf{H}} \cdot \mathrm{Adv}^{\text{OW-CPA}}_{\Pi_{\mathrm{KEM}}}(\mathcal{B}_b).
\tag{30}
\]

**Game \(\mathbf{G}_7^b\):** This game is the same as \(\mathbf{G}_6^b\), except that the oracle \(\mathsf{TEST}\) directly sets \(K_0^*\) to \(r^*\), rather than \(\mathsf{sKey}[\mathsf{sID}^*]\). Since outputting 1 in game \(\mathbf{G}_6^b\) guarantees \(\{s_{\mathsf{init}}, s_{\mathsf{resp}}\} = \{\mathsf{sID}^*\} \cup \mathfrak{M}(\mathsf{sID}^*)\) and \((i^*, j^*) = (\mathsf{holder}[s_{\mathsf{init}}], \mathsf{peer}[s_{\mathsf{init}}])\), the \(K_0^*\) in game \(\mathbf{G}_6^b\) is also \(r^*\) if it finally outputs 1. Thus, game \(\mathbf{G}_7^b\) is only a conceptual change and

\[
\Pr\left[1 \leftarrow \mathbf{G}_6^b\right] = \Pr\left[1 \leftarrow \mathbf{G}_7^b\right] .
\tag{31}
\]

**Game \(\mathbf{G}_8^b\):** This game is the same as \(\mathbf{G}_7^b\), except that in \(\mathsf{Session}(i^*, j^*)\), it sets \(K_{\mathsf{resp}} = K_{\mathsf{init}} := 0\). Similar to the above game hop, since outputting 1 in game \(\mathbf{G}_7^b\) guarantees \(\{s_{\mathsf{init}}, s_{\mathsf{resp}}\} = \{\mathsf{sID}^*\} \cup \mathfrak{M}(\mathsf{sID}^*)\) and \(\mathsf{sID}^*\) is fresh, the adversary \(\mathcal{A}\) never queries \(\mathsf{REVEAL}\) with \(s_{\mathsf{init}}\) or \(s_{\mathsf{resp}}\) to get the \(K_{\mathsf{init}}\) or \(K_{\mathsf{resp}}\) if the game finally outputs 1, and thus \(\mathcal{A}\) cannot detect our change in game \(\mathbf{G}_8^b\). Hence, we have

\[
\Pr\left[1 \leftarrow \mathbf{G}_7^b\right] = \Pr\left[1 \leftarrow \mathbf{G}_8^b\right] .
\tag{32}
\]

In game \(\mathbf{G}_8^b\), \(K_0^*\) and \(K_1^*\) are both uniformly random values in \(\mathcal{K}\), and thus

\[
\Pr\left[1 \leftarrow \mathbf{G}_8^0\right] = \Pr\left[1 \leftarrow \mathbf{G}_8^1\right] .
\tag{33}
\]

Finally, by combining Eq. (23) to Eq. (33), and folding adversaries \(\mathcal{B}_0\) and \(\mathcal{B}_1\) into one adversary \(\mathcal{B}\), we obtain

\(\textbf{Case 1} \le 2S \cdot \gamma(\Pi_{\mathrm{PKE}}.\mathsf{Enc}) + 4S^2 N^2 \cdot \delta_{\mathrm{P}} + 2S^2 N^2 \cdot \delta_{\mathrm{K}} + 2S^2 N^2 q_{\mathsf{H}} \cdot \mathrm{Adv}^{\text{OW-CPA}}_{\Pi_{\mathrm{KEM}}}(\mathcal{B}).\)

This completes the proof of Lemma 4. \(\square\)

<!-- PDF page 72 -->

### A.2 Proof of Lemma 5

*Proof.* To prove this lemma, we introduce a sequence of games \(\mathbf{G}_0^b\) to \(\mathbf{G}_8^b\) (\(b \in \{0, 1\}\)) as shown in Fig. 10. In these games, \(\mathsf{H}_{\mathsf{init}}\), \(\mathsf{H}_{\mathsf{resp}}\), \(\mathsf{G}\), and \(\mathsf{H}\) are random oraces, and the adversary \(\mathcal{A}\) can also query a set of oracles \(\mathcal{O}_{\mathrm{AKE}} = \{\mathsf{EST}, \mathsf{INIT}, \mathsf{DER}_{\mathsf{resp}}, \mathsf{DER}_{\mathsf{init}}, \mathsf{REVEAL}, \mathsf{REV\text{-}STATE}, \mathsf{CORRUPT}, \mathsf{TEST}\}\).

**Game \(\mathbf{G}_0^b\):** This game is the same as \(\mathsf{KeyIND}^{\mathcal{A},b}_{\Pi_{\mathrm{AKE}}}\) (Fig. 4), except that it additionally checks whether \(\mathfrak{M}(\mathsf{sID}^*) \ne \varnothing\) and \(\neg sk \wedge \mathsf{st}\) occurs, and directly returns 0 if the check fails. Thus,

\[
\Pr\left[1 \leftarrow \mathbf{G}_0^b\right] = \Pr\left[1 \leftarrow \mathsf{KeyIND}^{\mathcal{A},b}_{\Pi_{\mathrm{AKE}}} \wedge \mathfrak{M}(\mathsf{sID}^*) \ne \varnothing \wedge \neg sk \wedge \mathsf{st}\right] .
\tag{34}
\]

**Game \(\mathbf{G}_1^b\):** Based on game \(\mathbf{G}_0^b\), this game also checks whether \(\lvert \mathfrak{M}(\mathsf{sID}^*) \rvert = 1\), and directly returns 0 if this check fails.

Let \(\mathsf{Bad}_{\mathfrak{M}}\) denote the event that \(\lvert \mathfrak{M}(\mathsf{sID}^*) \rvert > 1\). If \(\mathsf{Bad}_{\mathfrak{M}}\) does not occur, the number of elements of the set \(\mathfrak{M}(\mathsf{sID}^*)\) is at most 1 throughout the execution, which implies games \(\mathbf{G}_0^b\) and \(\mathbf{G}_1^b\) are equivalent. We next analyze the probability of \(\mathsf{Bad}_{\mathfrak{M}}\) according to the role of \(\mathsf{sID}^*\).

- If \(\mathsf{role}[\mathsf{sID}^*] = \mathsf{initiator}\), by the definition of the matching session (Definition 9), \(\mathsf{Bad}_{\mathfrak{M}}\) occuring implies that the adversary \(\mathcal{A}\) has performed the following operations:
    - \(\mathcal{A}\) establishes a new session \(\mathsf{sID}'\), which is different from another session \(\mathsf{sID}\) contained in the set \(\mathfrak{M}(\mathsf{sID}^*)\). Here \(\mathsf{role}[\mathsf{sID}] = \mathsf{responder}\), \(\mathsf{rece}[\mathsf{sID}] = \mathsf{sent}[\mathsf{sID}^*]\), \(\mathsf{sent}[\mathsf{sID}] = \mathsf{rece}[\mathsf{sID}^*]\), and \(\mathsf{sent}[\mathsf{sID}] = (c_i, \widetilde{c})\) is generated by querying \(\mathsf{DER}_{\mathsf{resp}}\). Then, \(\mathcal{A}\) queries \(\mathsf{DER}_{\mathsf{resp}}\) with \((\mathsf{sID}', \mathsf{sent}[\mathsf{sID}^*])\) to label \(\mathsf{sID}'\) as the responder session, and finally obtains the return value \((c_i', \widetilde{c}')\) equals to \(\mathsf{sent}[\mathsf{sID}](= (c_i, \widetilde{c}))\).

    During this process, the oracle \(\mathsf{DER}_{\mathsf{resp}}\) always generates and outputs two ciphertexts of \(\Pi_{\mathrm{PKE}}\) and \(\Pi_{\mathrm{KEM}}\) honestly. Hence, the probability that \(\mathsf{DER}_{\mathsf{resp}}\) produces the same output is bounded by \(\gamma(\Pi_{\mathrm{PKE}}.\mathsf{Enc}) \cdot \gamma(\Pi_{\mathrm{KEM}}.\mathsf{Encap})\), where \(\gamma(\Pi_{\mathrm{PKE}}.\mathsf{Enc})\) is the encry-collision probability of \(\Pi_{\mathrm{PKE}}\), and \(\gamma(\Pi_{\mathrm{KEM}}.\mathsf{Encap})\) is the encap-collision probability of \(\Pi_{\mathrm{KEM}}\) (Definition 1, 5). Since \(\mathcal{A}\) can establish at most \(S-1\) sessions apart from the test session, the probability that \(\mathsf{Bad}_{\mathfrak{M}}\) occurs under \(\mathsf{role}[\mathsf{sID}^*] = \mathsf{initiator}\) is at most \((S-1) \cdot \gamma(\Pi_{\mathrm{PKE}}.\mathsf{Enc}) \cdot \gamma(\Pi_{\mathrm{KEM}}.\mathsf{Encap})\).
- If \(\mathsf{role}[\mathsf{sID}^*] = \mathsf{responder}\), by the definition of the matching session (Definition 9), \(\mathsf{Bad}_{\mathfrak{M}}\) occuring implies that \(\mathcal{A}\) has performed the following operations: \(\mathcal{A}\) establishes a new session \(\mathsf{sID}'\), which is different from another session \(\mathsf{sID}\) contained in the set \(\mathfrak{M}(\mathsf{sID}^*)\); then \(\mathcal{A}\) queries \(\mathsf{INIT}\) with \(\mathsf{sID}'\) to label \(\mathsf{sID}'\) as the initiator session, and finally obtains the return value \((c_j', \widetilde{pk}')\) equals to \(\mathsf{sent}[\mathsf{sID}](= (c_j, \widetilde{pk}))\), where \(\mathsf{sent}[\mathsf{sID}]\) is also gnerated by querying \(\mathsf{INIT}\). During this process, the oracle \(\mathsf{INIT}\) always generates a ciphertext of \(\Pi_{\mathrm{PKE}}\) and a public key of \(\Pi_{\mathrm{KEM}}\) honestly. Hence, the probability that \(\mathsf{INIT}\) produces the same output is bounded by \(\gamma(\Pi_{\mathrm{PKE}}.\mathsf{Enc}) \cdot \gamma(\Pi_{\mathrm{KEM}}.\mathsf{KeyGen})\), where \(\gamma(\Pi_{\mathrm{KEM}}.\mathsf{KeyGen})\) denotes the key-collision probability of \(\Pi_{\mathrm{KEM}}\) (Definition 5). Since \(\mathcal{A}\) can establish at most \(S-1\)

<!-- PDF page 73 -->

**GAMES \(\mathbf{G}_0^b\)-\(\mathbf{G}_{15}^b\)** \((b \in \{0, 1\})\)

1, \(cnt := 0\) \
&emsp;\(\mathsf{sID}^* := 0\) \
2, \(\mathsf{H}_{\mathsf{init}}, \mathsf{H}_{\mathsf{resp}}, \mathsf{H} \xleftarrow{\$} \mathrm{Fcs}[\{0, 1\}^*, \mathcal{K}]\) \
&emsp;\(\mathsf{G} \xleftarrow{\$} \mathrm{Fcs}[\mathcal{M}, \mathcal{R}]\) \
&emsp;\(s_{\mathsf{init}}, s_{\mathsf{resp}} \xleftarrow{\$} \{1, \ldots, S\}\) //\(\mathbf{G}_{2}^{b}\text{-}\mathbf{G}_{15}^{b}\) \
&emsp;\(i^*, j^* \xleftarrow{\$} \{1, \ldots, N\}\) //\(\mathbf{G}_{2}^{b}\text{-}\mathbf{G}_{15}^{b}\) \
&emsp;\(\mathsf{Flag} := 0\) //\(\mathbf{G}_{7}^{b}\) \
&emsp;\(\mathsf{G} := \mathsf{G}_{\text{good}}\) //\(\mathbf{G}_{8}^{b}\text{-}\mathbf{G}_{11}^{b}\) \
&emsp;\(r^* \xleftarrow{\$} \mathcal{R}\) //\(\mathbf{G}_{13}^{b}\text{-}\mathbf{G}_{15}^{b}\) \
&emsp;\(k^* \xleftarrow{\$} \mathcal{K}\) //\(\mathbf{G}_{13}^{b}\text{-}\mathbf{G}_{15}^{b}\) \
3, **for** \(i \in \{1, \ldots, N\}\) \
&emsp;&emsp;\((pk_i, sk_i) \leftarrow \Pi_{\mathrm{PKE}}.\mathsf{KeyGen}\), \(s_i \xleftarrow{\$} \mathcal{M}\) \
&emsp;&emsp;\(sk_i' := (sk_i, s_i)\), \(crp[i] := \) **false** \
&emsp;**end for** \
&emsp;**run** \(\mathsf{Session}(i^*, j^*)\) //\(\mathbf{G}_{3}^{b}\text{-}\mathbf{G}_{15}^{b}\) \
4, \(b' \leftarrow \mathcal{A}^{\mathcal{O}_{\mathrm{AKE}}, \mathsf{H}_{\mathsf{init}}, \mathsf{H}_{\mathsf{resp}}, \mathsf{G}, \mathsf{H}}(pk_1, \ldots, pk_N)\) \
5, **if** \(\mathsf{sID}^*\) is not fresh, **return** 0 \
&emsp;**if** \(\mathfrak{M}(\mathsf{sID}^*) = \varnothing \vee sk \vee stRev[\mathsf{sID}^*] = \) **false** //\(\mathbf{G}_{0}^{b}\text{-}\mathbf{G}_{15}^{b}\) \
&emsp;&emsp;**return** 0 //\(\mathbf{G}_{0}^{b}\text{-}\mathbf{G}_{15}^{b}\) \
&emsp;**if** \(\lvert \mathfrak{M}(\mathsf{sID}^*) \rvert \ne 1\), **return** 0 //\(\mathbf{G}_{1}^{b}\text{-}\mathbf{G}_{15}^{b}\) \
&emsp;**if** \(\mathsf{role}[s_{\mathsf{init}}] \ne \mathsf{initiator} \vee \mathsf{role}[s_{\mathsf{resp}}] \ne \mathsf{responder}\) //\(\mathbf{G}_{2}^{b}\text{-}\mathbf{G}_{15}^{b}\) \
&emsp;&emsp;\(\vee\ \{s_{\mathsf{init}}, s_{\mathsf{resp}}\} \ne \{\mathsf{sID}^*\} \cup \mathfrak{M}(\mathsf{sID}^*)\) //\(\mathbf{G}_{2}^{b}\text{-}\mathbf{G}_{15}^{b}\) \
&emsp;&emsp;\(\vee\ (i^*, j^*) \ne (\mathsf{holder}[s_{\mathsf{init}}], \mathsf{peer}[s_{\mathsf{init}}])\) //\(\mathbf{G}_{2}^{b}\text{-}\mathbf{G}_{15}^{b}\) \
&emsp;&emsp;**return** 0 //\(\mathbf{G}_{2}^{b}\text{-}\mathbf{G}_{15}^{b}\) \
6, **return** \(b'\)

\(\mathsf{DER}_{\mathsf{init}}(\mathsf{sID}, M')\)

1, **if** \(\mathsf{holder}[\mathsf{sID}] = \bot \vee \mathsf{st}[\mathsf{sID}] = \bot \vee \mathsf{sKey}[\mathsf{sID}] \ne \bot\) \
&emsp;&emsp;**return** \(\bot\) \
2, **if** \(\mathsf{sID} = s_{\mathsf{init}} \wedge M' = \widetilde{M}'\) //\(\mathbf{G}_{3}^{b}\text{-}\mathbf{G}_{15}^{b}\) \
&emsp;&emsp;\(\mathsf{sKey}[s_{\mathsf{init}}] := K_{\mathsf{init}}\) //\(\mathbf{G}_{3}^{b}\text{-}\mathbf{G}_{15}^{b}\) \
&emsp;&emsp;\(\mathsf{rece}[s_{\mathsf{init}}] := \widetilde{M}'\) //\(\mathbf{G}_{3}^{b}\text{-}\mathbf{G}_{15}^{b}\) \
&emsp;**else** \
&emsp;&emsp;\((i, j) := (\mathsf{holder}[\mathsf{sID}], \mathsf{peer}[\mathsf{sID}])\) \
&emsp;&emsp;**Parse** \(\mathsf{st}[\mathsf{sID}]\) **as** \((M, \widetilde{sk}, m_j)\) \
&emsp;&emsp;**Parse** \(M'\) **as** \((c_i, \widetilde{c})\) \
&emsp;&emsp;**if** \(i = i^*,\ j \ne i^*, K_i := \mathsf{H}_1(c_i, m_j, K', i, j, M, M')\) //\(\mathbf{G}_{11}^{b}\text{-}\mathbf{G}_{15}^{b}\) \
&emsp;&emsp;**if** \(i = i^*,\ j = i^*, K_i := \mathsf{H}_3(c_i, c_j, K', i, j, M, M')\) //\(\mathbf{G}_{11}^{b}\text{-}\mathbf{G}_{15}^{b}\) \
&emsp;&emsp;\(m_i' := \Pi_{\mathrm{PKE}}.\mathsf{Dec}(sk_i, c_i)\) \
&emsp;&emsp;\(K' := \Pi_{\mathrm{KEM}}.\mathsf{Decap}(\widetilde{sk}, \widetilde{c})\) \
&emsp;&emsp;**if** \(m_i' = \bot \vee \Pi_{\mathrm{PKE}}.\mathsf{Enc}(pk_i, m_i'; \mathsf{G}(m_i')) \ne c_i\) \
&emsp;&emsp;&emsp;\(K_i := \mathsf{H}_{\mathsf{init}}(s_i, c_i, m_j, \widetilde{c}, i, j, M, M')\) \
&emsp;&emsp;&emsp;**if** \(i = i^*,\ K_i := \mathsf{F}_{\mathsf{I}}(c_i, m_j, \widetilde{c}, i, j, M, M')\) //\(\mathbf{G}_{6}^{b}\text{-}\mathbf{G}_{15}^{b}\) \
&emsp;&emsp;**else** \(K_i := \mathsf{H}(m_i', m_j, K', i, j, M, M')\) \
&emsp;&emsp;**else** \(K_i := \widehat{\mathsf{H}}(m_i', m_j, K', i, j, M, M')\) //\(\mathbf{G}_{10}^{b}\text{-}\mathbf{G}_{15}^{b}\) \
&emsp;&emsp;\(\mathsf{sKey}[\mathsf{sID}] := K_i\) \
&emsp;&emsp;\(\mathsf{rece}[\mathsf{sID}] := M'\)

\(\mathsf{INIT}(\mathsf{sID})\)

1, **if** \(\mathsf{holder}[\mathsf{sID}] = \bot \vee \mathsf{sent}[\mathsf{sID}] \ne \bot\), **return** \(\bot\) \
2, \(\mathsf{role}[\mathsf{sID}] := \mathsf{initiator}\) \
3, **if** \(\mathsf{sID} = s_{\mathsf{init}}\) //\(\mathbf{G}_{3}^{b}\text{-}\mathbf{G}_{15}^{b}\) \
&emsp;&emsp;\((\mathsf{sent}[s_{\mathsf{init}}], \mathsf{st}[s_{\mathsf{init}}]) := (\widetilde{M}, (\widetilde{M}, \widetilde{sk}^*, m_{j^*}))\) //\(\mathbf{G}_{3}^{b}\text{-}\mathbf{G}_{15}^{b}\) \
&emsp;&emsp;**return** \(\widetilde{M}\) \
&emsp;**else** \
&emsp;&emsp;\((i, j) := (\mathsf{holder}[\mathsf{sID}], \mathsf{peer}[\mathsf{sID}])\) \
&emsp;&emsp;\((M, st) \leftarrow \mathsf{GC\text{-}AKE.Init}(sk_i, pk_j)\) \
&emsp;&emsp;**if** \(M = \widetilde{M}\), \(\mathsf{Flag} := 1\) //\(\mathbf{G}_{7}^{b}\text{-}\mathbf{G}_{15}^{b}\) \
&emsp;&emsp;\((\mathsf{sent}[\mathsf{sID}], \mathsf{st}[\mathsf{sID}]) := (M, st)\) \
&emsp;&emsp;**return** \(M\)

\(\mathsf{DER}_{\mathsf{resp}}(\mathsf{sID}, M)\)

1, **if** \(\mathsf{holder}[\mathsf{sID}] = \bot \vee \mathsf{sKey}[\mathsf{sID}] \ne \bot\) \
&emsp;\(\vee\ \mathsf{role}[\mathsf{sID}] = \mathsf{initiator}\), **return** \(\bot\) \
2, \(\mathsf{role}[\mathsf{sID}] := \mathsf{responder}\) \
3, **if** \(\mathsf{sID} = s_{\mathsf{resp}} \wedge M = \widetilde{M}\) //\(\mathbf{G}_{3}^{b}\text{-}\mathbf{G}_{15}^{b}\) \
&emsp;&emsp;\(\mathsf{sKey}[s_{\mathsf{resp}}] := K_{\mathsf{resp}}\) //\(\mathbf{G}_{3}^{b}\text{-}\mathbf{G}_{15}^{b}\) \
&emsp;&emsp;\((\mathsf{sent}[s_{\mathsf{resp}}], \mathsf{rece}[s_{\mathsf{resp}}]) := (\widetilde{M}', \widetilde{M})\) //\(\mathbf{G}_{3}^{b}\text{-}\mathbf{G}_{15}^{b}\) \
&emsp;&emsp;**return** \(\widetilde{M}'\) //\(\mathbf{G}_{3}^{b}\text{-}\mathbf{G}_{15}^{b}\) \
&emsp;**else** \
&emsp;&emsp;\((j, i) := (\mathsf{holder}[\mathsf{sID}], \mathsf{peer}[\mathsf{sID}])\) \
&emsp;&emsp;**Parse** \(M\) **as** \((\widetilde{pk}, c_j)\) \
&emsp;&emsp;\(m_i \xleftarrow{\$} \mathcal{M}\), \(c_i := \Pi_{\mathrm{PKE}}.\mathsf{Enc}(pk_i, m_i; \mathsf{G}(m_i))\) \
&emsp;&emsp;\((\widetilde{c}, K^*) = \Pi_{\mathrm{KEM}}.\mathsf{Encap}(\widetilde{pk})\), \(M' := (c_i, c^*)\) \
&emsp;&emsp;**if** \((M, M') = (\widetilde{M}, \widetilde{M}')\), \(\mathsf{Flag} := 1\) //\(\mathbf{G}_{7}^{b}\text{-}\mathbf{G}_{15}^{b}\) \
&emsp;&emsp;**if** \(j = i^*,\ i \ne i^*, K_r := \mathsf{H}_2(m_i, c_j, K^*, i, j, M, M')\) //\(\mathbf{G}_{11}^{b}\text{-}\mathbf{G}_{15}^{b}\) \
&emsp;&emsp;**if** \(j = i^*,\ i = i^*, K_r := \mathsf{H}_3(c_i, c_j, K^*, i, j, M, M')\) //\(\mathbf{G}_{11}^{b}\text{-}\mathbf{G}_{15}^{b}\) \
&emsp;&emsp;\(m_j' := \Pi_{\mathrm{PKE}}.\mathsf{Dec}(sk_j, c_j)\) \
&emsp;&emsp;**if** \(m_j' = \bot \vee \Pi_{\mathrm{PKE}}.\mathsf{Enc}(pk_j, m_j; \mathsf{G}(m_j')) \ne c_j\) \
&emsp;&emsp;&emsp;\(K_r := \mathsf{H}_{\mathsf{resp}}(s_j, m_i, c_j, K^*, i, j, M, M')\) \
&emsp;&emsp;&emsp;**if** \(j = i^*,\ K_r := \mathsf{F}_{\mathsf{R}}(m_i, c_j, K^*, i, j, M, M')\) //\(\mathbf{G}_{6}^{b}\text{-}\mathbf{G}_{15}^{b}\) \
&emsp;&emsp;**else** \(K_r := \mathsf{H}(m_i, m_j', K^*, i, j, M, M')\) \
&emsp;&emsp;**else** \(K_r := \widehat{\mathsf{H}}(m_i, m_j', K^*, i, j, M, M')\) //\(\mathbf{G}_{10}^{b}\text{-}\mathbf{G}_{15}^{b}\) \
&emsp;&emsp;\(\mathsf{sKey}[\mathsf{sID}] := K_r\), \((\mathsf{sent}[\mathsf{sID}], \mathsf{rece}[\mathsf{sID}]) := (M', M)\) \
&emsp;&emsp;**return** \(M'\)

\(\mathsf{TEST}(\mathsf{sID})\) //only one query

1, \(\mathsf{sID}^* := \mathsf{sID}\) //test session's id \
2, **if** \(\mathsf{sKey}[\mathsf{sID}^*] = \bot\), **return** \(\bot\) \
3, \(K_0^* := \mathsf{sKey}[\mathsf{sID}^*]\), \(K_1^* \leftarrow \mathcal{K}\) \
&emsp;\(K_0^* := k^*\), \(K_1^* \leftarrow \mathcal{K}\) //\(\mathbf{G}_{14}^{b}\text{-}\mathbf{G}_{15}^{b}\) \
4, **return** \(K_b^*\)

\(\mathsf{CORRUPT}(i \in \{1, \ldots, N\})\)

\(crp[i] := \) **true** \
**if** \(i = i^*\), **return** 0 //\(\mathbf{G}_{5}^{b}\text{-}\mathbf{G}_{15}^{b}\) \
**return** \((sk_i, s_i)\)

**Fig. 10:** Games \(\mathbf{G}_0^b\) to \(\mathbf{G}_{15}^b\) used in the proof of Lemma 5. Here for brevity, we only list the oracles \(\mathsf{TEST}\), \(\mathsf{CORRUPT}\), \(\mathsf{INIT}\), \(\mathsf{DER}_{\mathsf{resp}}\) and \(\mathsf{DER}_{\mathsf{init}}\) that need to be modified in our game sequence. The definitions of all other unlisted oracles are identical to those given in Fig. 4.

<!-- PDF page 74 -->

sessions apart from the test session, the probability that \(\mathsf{Bad}_{\mathfrak{M}}\) occurs under \(\mathsf{role}[\mathsf{sID}^*] = \mathsf{responder}\) is at most \((S - 1) \cdot \gamma(\Pi_{\mathrm{PKE}}.\mathsf{Enc}) \cdot \gamma(\Pi_{\mathrm{KEM}}.\mathsf{KeyGen})\).

Combining the above analysis, we have

\[
\begin{aligned}
& \left\lvert \Pr\left[1 \leftarrow \mathbf{G}_0^b\right] - \Pr\left[1 \leftarrow \mathbf{G}_1^b\right] \right\rvert \\
\le{} & \Pr\left[\mathsf{Bad}_{\mathfrak{M}}\right] \\
={} & \Pr\left[\mathsf{Bad}_{\mathfrak{M}} \wedge \mathsf{role}[\mathsf{sID}^*] = \mathsf{initiator}\right] + \Pr\left[\mathsf{Bad}_{\mathfrak{M}} \wedge \mathsf{role}[\mathsf{sID}^*] = \mathsf{responder}\right] \\
\le{} & (S - 1) \cdot \gamma(\Pi_{\mathrm{PKE}}.\mathsf{Enc}) \cdot (\gamma(\Pi_{\mathrm{KEM}}.\mathsf{Encap}) + \gamma(\Pi_{\mathrm{KEM}}.\mathsf{KeyGen})).
\end{aligned}
\tag{35}
\]

**Game \(\mathbf{G}_2^b\):** This game is the same as \(\mathbf{G}_1^b\), except that at the very beginning, it uniformly samples two sessions \(s_{\mathsf{init}}\), \(s_{\mathsf{resp}}\) from \(\{1, \ldots, S\}\) and two indexs \(i^*\), \(j^*\) form \(\{1, \ldots, N\}\), and checks whether \(\mathsf{role}[s_{\mathsf{init}}] = \mathsf{initiator}\), \(\mathsf{role}[s_{\mathsf{resp}}] = \mathsf{responder}\), \(\{s_{\mathsf{init}}, s_{\mathsf{resp}}\} = \{\mathsf{sID}^*\} \cup \mathfrak{M}(\mathsf{sID}^*)\), and \((i^*, j^*) = (\mathsf{holder}[s_{\mathsf{init}}], \mathsf{peer}[s_{\mathsf{init}}])\) at the end. If such check fails, game \(\mathbf{G}_2^b\) directly returns 0.

In game \(\mathbf{G}_1^b\), the additional check \(\mathfrak{M}(\mathsf{sID}^*) \ne \varnothing \wedge \lvert \mathfrak{M}(\mathsf{sID}^*) \rvert = 1\) ensures that the set \(\mathfrak{M}(\mathsf{sID}^*)\) contains exactly one session, which we denote by \(\mathsf{msID}^*\). Since \(\mathsf{msID}^*\) is the matching session of \(\mathsf{sID}^*\), the roles of \(\mathsf{sID}^*\) and \(\mathsf{msID}^*\) must be one \(\mathsf{initiator}\) and the other \(\mathsf{responder}\). With this observation, in game \(\mathbf{G}_2^b\), we make a random guess at the beginning of the game, hoping to directly obtain \(\mathsf{sID}^*\) and \(\mathsf{msID}^*\) (i.e., the \(s_{\mathsf{init}}\) and \(s_{\mathsf{resp}}\)). In addition, we also guess that the holder and peer of session \(s_{\mathsf{init}}\) are \(i^*\) and \(j^*\), respectively. These guessing steps are necessary; with it, we can embed the challenge ciphertext of \(\Pi_{\mathrm{PKE}}\) into the key negotiation process between \(s_{\mathsf{init}}\) and \(s_{\mathsf{resp}}\). As for the difference between games \(\mathbf{G}_1^b\) and \(\mathbf{G}_2^b\), we have

\[
\Pr\left[1 \leftarrow \mathbf{G}_1^b\right] = S^2 N^2 \cdot \Pr\left[1 \leftarrow \mathbf{G}_2^b\right] .
\tag{36}
\]

**Game \(\mathbf{G}_3^b\):** This game is the same as \(\mathbf{G}_2^b\), except that it introduces a new procedure \(\mathsf{Session}(i^*, j^*)\) as shown in Fig. 11 and modifies the computations of \(\mathsf{INIT}\), \(\mathsf{DER}_{\mathsf{resp}}\) and \(\mathsf{DER}_{\mathsf{init}}\) according to the internal random values generated by \(\mathsf{Session}(i^*, j^*)\), as detailed below:

- \(\mathsf{Session}(i^*, j^*)\) honestly simulates the key negotiation process between users \(\mathsf{P}_{i^*}\) and \(\mathsf{P}_{j^*}\). Here, \(\mathsf{P}_{i^*}\) acts as the initiator; it generates the ephemeral key pair \((\widetilde{pk}^*, \widetilde{sk}^*)\) of \(\Pi_{\mathrm{KEM}}\) and returns \(\widetilde{M} := (\widetilde{pk}^*, c_{j^*})\) to \(\mathsf{P}_{j^*}\). As the responder, \(\mathsf{P}_{j^*}\) generates the key \(K_{\mathsf{resp}}\) after receiving \(\widetilde{M}\) and sends back \(\widetilde{M}' := (c_{i^*}, \widetilde{c}^*)\) to \(\mathsf{P}_{i^*}\). Finally, \(\mathsf{P}_{i^*}\) derives its session key \(K_{\mathsf{init}}\).
- For \(\mathsf{INIT}\), if the input is \(s_{\mathsf{init}}\), it sets \((\mathsf{sent}[s_{\mathsf{init}}], \mathsf{st}[s_{\mathsf{init}}]) = (\widetilde{M}, (\widetilde{M}, \widetilde{sk}^*, m_{j^*}))\) and returns \(\widetilde{M}\). For \(\mathsf{DER}_{\mathsf{init}}\), if the input is \((s_{\mathsf{init}}, \widetilde{M}')\), it sets \(\mathsf{sKey}[s_{\mathsf{init}}] := K_{\mathsf{init}}\) and \(\mathsf{rece}[s_{\mathsf{init}}] := \widetilde{M}'\).
- For \(\mathsf{DER}_{\mathsf{resp}}\), if the input is \((s_{\mathsf{resp}}, \widetilde{M})\), it sets \(\mathsf{sKey}[s_{\mathsf{resp}}] := K_{\mathsf{resp}}\), \((\mathsf{sent}[s_{\mathsf{resp}}], \mathsf{rece}[s_{\mathsf{resp}}]) := (\widetilde{M}', \widetilde{M})\), and then returns \(\widetilde{M}'\).

For all remaining inputs, \(\mathsf{INIT}\), \(\mathsf{DER}_{\mathsf{resp}}\) and \(\mathsf{DER}_{\mathsf{init}}\) perform their computations in accordance with the specifications given in Fig. 4.

<!-- PDF page 75 -->

**\(\mathsf{Session}(i^*, j^*)\) //\(\mathbf{G}_3^b\)**

1, \(m_{j^*} \xleftarrow{\$} \mathcal{M}\), \(c_{j^*} := \Pi_{\mathrm{PKE}}.\mathsf{Enc}(pk_{j^*}, m_{j^*}; \mathsf{G}(m_{j^*}))\) \
&emsp;\((\widetilde{pk}^*, \widetilde{sk}^*) \leftarrow \Pi_{\mathrm{KEM}}.\mathsf{KeyGen}\), \(\widetilde{M} := (\widetilde{pk}^*, c_{j^*})\) \
2, \(m_{i^*} \xleftarrow{\$} \mathcal{M}\), \(c_{i^*} := \Pi_{\mathrm{PKE}}.\mathsf{Enc}(pk_{i^*}, m_{i^*}; \mathsf{G}(m_{i^*}))\) \
&emsp;\((\widetilde{c}^*, K^*) \leftarrow \Pi_{\mathrm{KEM}}.\mathsf{Encap}(\widetilde{pk}^*)\), \(\widetilde{M}' := (c_{i^*}, \widetilde{c}^*)\) \
&emsp;\(m_{j^*}' := \Pi_{\mathrm{PKE}}.\mathsf{Dec}(sk_{j^*}, c_{j^*})\) \
&emsp;**if** \(c_{j^*} \ne \Pi_{\mathrm{PKE}}.\mathsf{Enc}(pk_{j^*}, m_{j^*}'; \mathsf{G}(m_{j^*}'))\) \
&emsp;&emsp;\(K_{\mathsf{resp}} := \mathsf{H}_{\mathsf{resp}}(s_{j^*}, m_{i^*}, c_{j^*}, K^*, i^*, j^*, \widetilde{M}, \widetilde{M}')\) \
&emsp;\(K_{\mathsf{resp}} := \mathsf{H}(m_{i^*}, m_{j^*}', K^*, i^*, j^*, \widetilde{M}, \widetilde{M}')\) \
3, \(m_{i^*}' := \Pi_{\mathrm{PKE}}.\mathsf{Dec}(sk_{i^*}, c_{i^*})\) \
&emsp;\(K' := \Pi_{\mathrm{KEM}}.\mathsf{Decap}(\widetilde{sk}^*, \widetilde{c}^*)\) \
&emsp;**if** \(c_{i^*} \ne \Pi_{\mathrm{PKE}}.\mathsf{Enc}(pk_{i^*}, m_{i^*}'; \mathsf{G}(m_{i^*}'))\) \
&emsp;&emsp;\(K_{\mathsf{init}} := \mathsf{H}_{\mathsf{init}}(s_{i^*}, c_{i^*}, m_{j^*}, \widetilde{c}^*, i^*, j^*, \widetilde{M}, \widetilde{M}')\) \
&emsp;\(K_{\mathsf{init}} := \mathsf{H}(m_{i^*}', m_{j^*}, K', i^*, j^*, \widetilde{M}, \widetilde{M}')\)

**\(\mathsf{Session}(i^*, j^*)\) //\(\mathbf{G}_4^b\)-\(\mathbf{G}_{15}^b\)**

1, \(m_{j^*} \xleftarrow{\$} \mathcal{M}\) \
&emsp;\(c_{j^*} := \Pi_{\mathrm{PKE}}.\mathsf{Enc}(pk_{j^*}, m_{j^*}; \mathsf{G}(m_{j^*}))\) \
&emsp;\((\widetilde{pk}^*, \widetilde{sk}^*) \leftarrow \Pi_{\mathrm{KEM}}.\mathsf{KeyGen}\) \
&emsp;\(\widetilde{M} := (\widetilde{pk}^*, c_{j^*})\) \
2, \(m_{i^*} \xleftarrow{\$} \mathcal{M}\) \
&emsp;\(c_{i^*} := \Pi_{\mathrm{PKE}}.\mathsf{Enc}(pk_{i^*}, m_{i^*}; \mathsf{G}(m_{i^*}))\) \
&emsp;\(c_{i^*} := \Pi_{\mathrm{PKE}}.\mathsf{Enc}(pk_{i^*}, m_{i^*}; r^*)\) //\(\mathbf{G}_{13}^b\)-\(\mathbf{G}_{15}^b\) \
&emsp;\((\widetilde{c}^*, K^*) \leftarrow \Pi_{\mathrm{KEM}}.\mathsf{Encap}(\widetilde{pk}^*)\) \
&emsp;\(\widetilde{M}' := (c_{i^*}, \widetilde{c}^*)\) \
3, \(K_{\mathsf{resp}} := \mathsf{H}(m_{i^*}, m_{j^*}, K^*, i^*, j^*, \widetilde{M}, \widetilde{M}')\) \
&emsp;\(K_{\mathsf{init}} := \mathsf{H}(m_{i^*}, m_{j^*}, K^*, i^*, j^*, \widetilde{M}, \widetilde{M}')\) \
&emsp;\(K_{\mathsf{resp}} = K_{\mathsf{init}} := k^*\) //\(\mathbf{G}_{13}^b\)-\(\mathbf{G}_{15}^b\) \
&emsp;\(K_{\mathsf{resp}} = K_{\mathsf{init}} := 0\) //\(\mathbf{G}_{15}^b\)

**Fig. 11:** The procedure \(\mathsf{Session}(i^*, j^*)\) used in the proof of Lemma 5.

In game \(\mathbf{G}_3^b\), we simulate the key negotiation process between \(s_{\mathsf{init}}\) and \(s_{\mathsf{resp}}\) in advance by executing \(\mathsf{Session}(i^*, j^*)\). We then perform several checks on the inputs of \(\mathsf{INIT}\), \(\mathsf{DER}_{\mathsf{resp}}\) and \(\mathsf{DER}_{\mathsf{init}}\), and insert certain random values generated during this simulated negotiation into the lists \(\mathsf{sKey}\), \(\mathsf{sent}\), \(\mathsf{rece}\), and \(\mathsf{st}\). Since outputting 1 in both \(\mathbf{G}_2^b\) and \(\mathbf{G}_3^b\) guarantees \(\{s_{\mathsf{init}}, s_{\mathsf{resp}}\} = \{\mathsf{sID}^*\} \cup \mathfrak{M}(\mathsf{sID}^*)\) and \((i^*, j^*) = (\mathsf{holder}[s_{\mathsf{init}}], \mathsf{peer}[s_{\mathsf{init}}])\), the key negotiation process of the test session \(\mathsf{sID}^*\) in \(\mathbf{G}_2^b\) is equivalent to that simulated by \(\mathsf{Session}(i^*, j^*)\) in \(\mathbf{G}_3^b\). Meanwhile, \(\mathbf{G}_3^b\) appropriately inserts corresponding random values into the lists \(\mathsf{sKey}\), \(\mathsf{sent}\), \(\mathsf{rece}\), and \(\mathsf{st}\). Hence, the modifications introduced in \(\mathbf{G}_3^b\) relative to \(\mathbf{G}_2^b\) do not change the adversary's view under the condition that the game outputs 1, and thus,

\[
\Pr\left[1 \leftarrow \mathbf{G}_2^b\right] = \Pr\left[1 \leftarrow \mathbf{G}_3^b\right] .
\tag{37}
\]

**Game \(\mathbf{G}_4^b\):** This game is the same as \(\mathbf{G}_3^b\), except that in \(\mathsf{Session}(i^*, j^*)\), it no longer perfroming decryption on \(c_{j^*}\) and \(c_{i^*}\) as well as decapsulation on \(\widetilde{c}^*\), and directly set \(K_{\mathsf{resp}} = K_{\mathsf{init}} := \mathsf{H}(m_{i^*}, m_{j^*}, K^*, i^*, j^*, \widetilde{M}, \widetilde{M}')\). Notice that if the decryptions of \(c_{j^*}\) and \(c_{i^*}\) and the decapsulation of \(\widetilde{c}^*\) all succeed without errors, that is, decrypting \(c_{j^*}\) (resp. \(c_{i^*}\)) yields \(m_{j^*}\) (resp. \(m_{i^*}\)) and decapsulating \(\widetilde{c}^*\) yields \(K^*\), then games \(\mathbf{G}_3^b\) and \(\mathbf{G}_4^b\) are equivalent. Hence, we have

\[
\begin{aligned}
& \left\lvert \Pr\left[1 \leftarrow \mathbf{G}_4^b\right] - \Pr\left[1 \leftarrow \mathbf{G}_5^b\right] \right\rvert \\
\le{} & 2 \cdot \underset{\substack{(pk, sk) \leftarrow \Pi_{\mathrm{PKE}}.\mathsf{KeyGen} \\ \mathsf{G} \xleftarrow{\$} \mathrm{Fcs}[\mathcal{M}, \mathcal{R}]}}{\mathbb{E}} \left[ \Pr_{m \xleftarrow{\$} \mathcal{M}} \left[ \begin{array}{l} \Pi_{\mathrm{PKE}}.\mathsf{Dec}(sk, c) \ne m, \\ c = \Pi_{\mathrm{PKE}}.\mathsf{Enc}(pk, m; \mathsf{G}(m)) \end{array} \right] \right] \\
& + \underset{(pk, sk) \leftarrow \Pi_{\mathrm{KEM}}.\mathsf{KeyGen}}{\mathbb{E}} \Pr \left[ \begin{array}{l} \Pi_{\mathrm{KEM}}.\mathsf{Decap}(sk, c) \ne K, \\ (c, K) \leftarrow \Pi_{\mathrm{KEM}}.\mathsf{Encap}(pk) \end{array} \right] \\
\le{} & 2 \cdot \delta_{\mathrm{P}} + \delta_{\mathrm{K}}.
\end{aligned}
\tag{38}
\]

<!-- PDF page 76 -->

The \(\mathsf{Session}(i^*, j^*)\) of game \(\mathbf{G}_4^b\) is clearly described in Fig. 11.

**Game \(\mathbf{G}_5^b\):** This game is the same as \(\mathbf{G}_4^b\), except that the oracle \(\mathsf{CORRUPT}\) directly returns 0 for the input \(i^*\). Notice that outputting 1 in game \(\mathbf{G}_4^b\) guarantees \(\{s_{\mathsf{init}}, s_{\mathsf{resp}}\} = \{\mathsf{sID}^*\} \cup \mathfrak{M}(\mathsf{sID}^*)\) and \((i^*, j^*) = (\mathsf{holder}[s_{\mathsf{init}}], \mathsf{peer}[s_{\mathsf{init}}])\). Therefore, in the **Case 2** we considered, the game outputting 1 implies that the adversary \(\mathcal{A}\) never queries \(\mathsf{CORRUPT}\) with \(i^*\) to get the long-term secret key \((sk_{i^*}, s_{i^*})\) of \(\mathsf{P}_{i^*}\). That is to say, under the condition that the game outputting 1, \(\mathcal{A}\) cannot detect our modification to \(\mathsf{CORRUPT}\). Thus

\[
\Pr\left[1 \leftarrow \mathbf{G}_4^b\right] = \Pr\left[1 \leftarrow \mathbf{G}_5^b\right] .
\tag{39}
\]

**Game \(\mathbf{G}_6^b\):** This game introduces two new random oracles \(\mathsf{F}_{\mathsf{R}}\) and \(\mathsf{F}_{\mathsf{I}}\), and modifies the keys produced by \(\mathsf{DER}_{\mathsf{resp}}\) and \(\mathsf{DER}_{\mathsf{init}}\). For \(\mathsf{DER}_{\mathsf{resp}}(\mathsf{sID}, M)\), if \((\mathsf{sID}, M) \ne (s_{\mathsf{resp}}, \widetilde{M})\), \(\mathsf{holder}[\mathsf{sID}] = i^*\), and decryption of \(c_j\) fails, \(K_r\) is set to \(\mathsf{F}_{\mathsf{R}}(m_i, c_j, K^*, i, j, M, M')\); for \(\mathsf{DER}_{\mathsf{init}}(\mathsf{sID}, M')\), if \((\mathsf{sID}, M') \ne (s_{\mathsf{init}}, \widetilde{M}')\), \(\mathsf{holder}[\mathsf{sID}] = i^*\), and decryption of \(c_i\) fails, \(K_i\) is set to \(\mathsf{F}_{\mathsf{I}}(c_i, m_j, \widetilde{c}, i, j, M, M')\).

It is easy to see that these two games are equivalent, if oracles \(\mathsf{H}_{\mathsf{resp}}\) and \(\mathsf{H}_{\mathsf{init}}\) are never queried with input \((s_{i^*}, \cdots)\) during the running of the adversary \(\mathcal{A}\). Since in both \(\mathbf{G}_5^b\) and \(\mathbf{G}_6^b\), \(s_{i^*}\) is uniformly sampled from \(\mathcal{M}\) and the running of \(\mathcal{A}\) no longer depends on \(s_{i^*}\), we have

\[
\left\lvert \Pr\left[1 \leftarrow \mathbf{G}_5^b\right] - \Pr\left[1 \leftarrow \mathbf{G}_6^b\right] \right\rvert \le \frac{q_{\mathsf{R}} + q_{\mathsf{I}}}{\lvert \mathcal{M} \rvert}.
\tag{40}
\]

**Game \(\mathbf{G}_7^b\):** This game is the same as \(\mathbf{G}_6^b\), except that it adds a flag in oracles \(\mathsf{INIT}\) and \(\mathsf{DER}_{\mathsf{resp}}\). Specifically, \(\mathbf{G}_7^b\) defines \(\mathsf{Flag} := 0\) at the game begins, and set \(\mathsf{Flag} = 1\) if \(\mathsf{INIT}(\mathsf{sID})\) with \(\mathsf{sID} \ne s_{\mathsf{init}}\) generates a \(M\) equals to \(\widetilde{M}\), or \(\mathsf{DER}_{\mathsf{resp}}(\mathsf{sID}, M)\) with \((\mathsf{sID}, M) \ne (s_{\mathsf{resp}}, \widetilde{M})\) generates a \(M'\) such that \((M, M') = (\widetilde{M}, \widetilde{M}')\). Game \(\mathbf{G}_7^b\) finally outputs 0 if \(\mathsf{Flag} = 1\).

Although the adversary \(\mathcal{A}\) can control the inputs of oracles \(\mathsf{INIT}\) and \(\mathsf{DER}_{\mathsf{resp}}\), they generate \(M\) and \(M'\) by honestly executing the protocol \(\mathsf{GC\text{-}AKE}\). This implies that if the \(\mathsf{Flag}\) of game \(\mathbf{G}_7^b\) finally equals 1, the following event must occur:

*Two independent runs of* \(\Pi_{\mathrm{KEM}}.\mathsf{KeyGen}\) *produce the same public key, or two independent runs of* \(\Pi_{\mathrm{KEM}}.\mathsf{Encap}(\widetilde{pk})\) *produce the same ciphertexts.*

At this point, by using the \(\gamma(\Pi_{\mathrm{KEM}}.\mathsf{KeyGen})\) and \(\gamma(\Pi_{\mathrm{KEM}}.\mathsf{Encap})\) defined in Definition 5, together with the fact that \(\mathcal{A}\) can establish at most \(S\) sessions, we have

\[
\left\lvert \Pr\left[1 \leftarrow \mathbf{G}_6^b\right] - \Pr\left[1 \leftarrow \mathbf{G}_7^b\right] \right\rvert \le S \cdot \gamma(\Pi_{\mathrm{KEM}}.\mathsf{KeyGen}) + S \cdot \gamma(\Pi_{\mathrm{KEM}}.\mathsf{Encap}).
\tag{41}
\]

Before defining the next game, we first introduce some parameters that will be used later. For a fixed \((pk, sk)\) pair sampled by \(\Pi_{\mathrm{PKE}}.\mathsf{KeyGen}\) and a \(m \in \mathcal{M}\), we define sets

\[
\mathcal{R}_{\text{bad}}(pk, sk, m) := \{r \in \mathcal{R} : \Pi_{\mathrm{PKE}}.\mathsf{Dec}(sk, \Pi_{\mathrm{PKE}}.\mathsf{Enc}(pk, m; r)) \ne m\}
\]

<!-- PDF page 77 -->

and

\[
\mathcal{R}_{\text{good}}(pk, sk, m) := \mathcal{R} \backslash \mathcal{R}_{\text{bad}}(pk, sk, m).
\tag{42}
\]

Here \(\mathcal{M}/\mathcal{R}\) is the message/randomness space of \(\Pi_{\mathrm{PKE}}\). Then, we define two parameters

\[
\delta(pk, sk, m) := \frac{\lvert \mathcal{R}_{\text{bad}}(pk, sk, m) \rvert}{\lvert \mathcal{R} \rvert} \text{ and } \delta(pk, sk) := \max_{m \in \mathcal{M}} \delta(pk, sk, m).
\tag{43}
\]

By the definition of \(\delta\)-correct given in Definition 2, we have

\[
\mathbb{E}_{(pk, sk) \leftarrow \Pi_{\mathrm{PKE}}.\mathsf{KeyGen}}[\delta(pk, sk)] \le \delta_{\mathrm{P}}
\]

since \(\Pi_{\mathrm{PKE}}\) is \(\delta_{\mathrm{P}}\)-correct.

**Game \(\mathbf{G}_8^b\):** This game is the same as \(\mathbf{G}_7^b\), except that \(\mathsf{G}\) is set as \(\mathsf{G}_{\text{good}}\), a function with domain \(\mathcal{M}\) and codomin \(\mathcal{R}\), and \(\mathsf{G}_{\text{good}}(m)\) is uniformly sampled from \(\mathcal{R}_{\text{good}}(pk_{i^*}, sk_{i^*}, m)\) for any \(m \in \mathcal{M}\).

For \(\mathsf{G} \xleftarrow{\$} \mathrm{Fcs}[\mathcal{M}, \mathcal{R}]\) and a fixed \((pk_{i^*}, sk_{i^*})\) sampled by \(\Pi_{\mathrm{KEM}}.\mathsf{KeyGen}\), we construct the following algorithm \(\mathcal{B}_b^{\mathsf{G}}(pk_{i^*}, sk_{i^*})\) (\(b \in \{0, 1\}\)) with classical oracle access to \(\mathsf{G}\):

- \(\mathcal{B}_b^{\mathsf{G}}(pk_{i^*}, sk_{i^*})\) runs game \(\mathbf{G}_7^b\) and finally returns the game's output. In particular, \(\mathcal{B}_b\) simulates random oracles \(\mathsf{H}_{\mathsf{init}}\), \(\mathsf{H}_{\mathsf{resp}}\), \(\mathsf{F}_{\mathsf{I}}\), \(\mathsf{F}_{\mathsf{R}}\), and \(\mathsf{H}\) on-the-fly, replaces the \((pk_{i^*}, sk_{i^*})\) generated in game \(\mathbf{G}_7^b\) by its own input, and replaces calls to \(\mathsf{G}\) in game \(\mathbf{G}_7^b\) by calls to its own oracle.

Here \(\mathcal{B}_b\) makes at most \(q_{\mathsf{G}}\) queries to its oracle \(\mathsf{G}\) and

\[
\Pr\left[1 \leftarrow \mathbf{G}_7^b : (pk_{i^*}, sk_{i^*})\right] = \Pr\left[1 \leftarrow \mathcal{B}_b^{\mathsf{G}}(pk_{i^*}, sk_{i^*}) : \mathsf{G} \xleftarrow{\$} \mathrm{Fcs}[\mathcal{M}, \mathcal{R}]\right] .
\tag{44}
\]

The \(\Pr[1 \leftarrow \mathbf{G} : (pk, sk)]\) used here and follows denotes the probability that game \(\mathbf{G}\) outputs 1 under a fixed \((pk, sk)\) pair. Since game \(\mathbf{G}_8^b\) is the same as game \(\mathbf{G}_7^b\) except that \(\mathsf{G}\) is changed into \(\mathsf{G}_{\text{good}}\), we have

\[
\Pr\left[1 \leftarrow \mathbf{G}_8^b : (pk_{i^*}, sk_{i^*})\right] = \Pr\left[1 \leftarrow \mathcal{B}_b^{\mathsf{G}_{\text{good}}}(pk_{i^*}, sk_{i^*})\right] .
\tag{45}
\]

Let \(\mathsf{N}_1 : \mathcal{M} \to \{0, 1\}\) be a random function such that \(\Pr[\mathsf{N}_1(m) = 1] = \delta(pk, sk, m)\) and \(\Pr\left[\mathsf{N}_1(m) = 0\right] = 1 - \delta(pk, sk, m)\) for any \(m \in \mathcal{M}\). Here the value \(\delta(pk, sk, m)\) is defined in Eq. (43). Let \(\mathsf{N}_2 : \mathcal{M} \to \{0, 1\}\) be a constant function such that \(\mathsf{N}_2(m) = 0\) for any \(m \in \mathcal{M}\). Then, by running \(\mathcal{B}_b^{\mathsf{G}}(pk_{i^*}, sk_{i^*})\), we construct an algorithm \(\mathcal{C}_b^{\mathsf{N}}(pk_{i^*}, sk_{i^*})\) (\(\mathsf{N} \in \{\mathsf{N}_1, \mathsf{N}_2\}\)) as shown in Fig. 12. Here \(\mathcal{C}_b^{\mathsf{N}}(pk_{i^*}, sk_{i^*})\) introduces a new oracle \(\mathsf{K}\) relates to its quantum oracle \(\mathsf{N}\) and replaces \(\mathsf{G}\) by \(\mathsf{K}\). Now by the definitions of algorithms \(\mathcal{B}_b\) and \(\mathcal{C}_b\), we have

\[
\begin{aligned}
& \left\lvert \Pr\left[1 \leftarrow \mathcal{B}_b^{\mathsf{G}}(pk_{i^*}, sk_{i^*}) : \mathsf{G} \xleftarrow{\$} \mathrm{Fcs}[\mathcal{M}, \mathcal{R}]\right] - \Pr\left[1 \leftarrow \mathcal{B}_b^{\mathsf{G}_{\text{good}}}(pk_{i^*}, sk_{i^*})\right] \right\rvert \\
={} & \left\lvert \Pr\left[1 \leftarrow \mathcal{C}_b^{\mathsf{N}_1}(pk_{i^*}, sk_{i^*})\right] - \Pr\left[1 \leftarrow \mathcal{C}_b^{\mathsf{N}_2}(pk_{i^*}, sk_{i^*})\right] \right\rvert \\
\overset{(a)}{\le}{} & q_{\mathsf{G}} \cdot \max_{m \in \mathcal{M}} \delta(pk_{i^*}, sk_{i^*}, m) \\
\overset{(b)}{=}{} & q_{\mathsf{G}} \cdot \delta(pk_{i^*}, sk_{i^*}).
\end{aligned}
\tag{46}
\]

<!-- PDF page 78 -->

Here \((a)\) follows from the fact that if \(\mathcal{C}_b\) never queries its oracle with any \(m\) satisfying \(\mathsf{N}(m) = 1\), then \(\mathcal{C}_b^{\mathsf{N}_1}\) and \(\mathcal{C}_b^{\mathsf{N}_2}\) are equivalent. \((b)\) uses the definition of \(\delta(pk, sk)\) shown in Eq. (43). By combining the above equation with Eq. (44) and Eq. (45), we obtain

\[
\left\lvert \Pr\left[1 \leftarrow \mathbf{G}_7^b : (pk_{i^*}, sk_{i^*})\right] - \Pr\left[1 \leftarrow \mathbf{G}_8^b : (pk_{i^*}, sk_{i^*})\right] \right\rvert \le q_{\mathsf{G}} \cdot \delta(pk_{i^*}, sk_{i^*}).
\]

By averaging over \((pk_{i^*}, sk_{i^*}) \leftarrow \Pi_{\mathrm{PKE}}.\mathsf{KeyGen}\), we finally obtain

\[
\left\lvert \Pr[1 \leftarrow \mathbf{G}_7^b] - \Pr[1 \leftarrow \mathbf{G}_8^b] \right\rvert \le q_{\mathsf{G}} \cdot \delta_{\mathrm{P}}.
\tag{47}
\]

**\(\mathcal{C}_b^{\mathsf{N}}(pk_{i^*}, sk_{i^*})\) \(b \in \{0, 1\}\)**

1: \(\mathsf{G} \xleftarrow{\$} \mathrm{Fcs}[\mathcal{M}, \mathcal{R}]\) \
2: \(\mathsf{G} := \mathsf{K}\) \
3: \(b \leftarrow \mathcal{B}_b^{\mathsf{G}}(pk_{i^*}, sk_{i^*})\) \
4: **return** \(b\)

**\(\mathsf{K}(m)\)**

1: **if** \(\mathsf{N}(m) = 0\) \
2: &emsp;**return** \(r \xleftarrow{\$} \mathcal{R}_{\text{good}}(pk_{i^*}, sk_{i^*}, m)\) \
3: **if** \(\mathsf{N}(m) = 1\) \
4: &emsp;**return** \(r \xleftarrow{\$} \mathcal{R}_{\text{bad}}(pk_{i^*}, sk_{i^*}, m)\)

**Fig. 12:** The algorithm \(\mathcal{C}_b^{\mathsf{N}}(pk_{i^*}, sk_{i^*})\) used in the proof of Lemma 5.

**Game \(\mathbf{G}_9^b\):** Unlike game \(\mathbf{G}_8^b\), this game modifies the definition of random oracle \(\mathsf{H}\) as follows.

\[
\mathsf{H}(m_1, m_2, K, i, j, M, M') := \begin{cases} \widetilde{\mathsf{H}}(m_1, m_2, K, i, j, M, M') & (M, M') = (\widetilde{M}, \widetilde{M}'), \\ \widehat{\mathsf{H}}(m_1, m_2, K, i, j, M, M') & (M, M') \ne (\widetilde{M}, \widetilde{M}'). \end{cases}
\tag{48}
\]

Here \(\widehat{\mathsf{H}}\) is further decomposed as:

\[
\begin{aligned}
& \widehat{\mathsf{H}}(m_1, m_2, K, i, j, M, M') \\
:= & \begin{cases}
\mathsf{H}_1(\Pi_{\mathrm{PKE}}.\mathsf{Enc}(pk_{i^*}, m_1; \mathsf{G}(m_1)), m_2, K, i, j, M, M') & i = i^*, j \ne i^*, \\
\mathsf{H}_2(m_1, \Pi_{\mathrm{PKE}}.\mathsf{Enc}(pk_{i^*}, m_2; \mathsf{G}(m_2)), K, i, j, M, M') & i \ne i^*, j = i^*, \\
\mathsf{H}_3 \begin{pmatrix} \Pi_{\mathrm{PKE}}.\mathsf{Enc}(pk_{i^*}, m_1; \mathsf{G}(m_1)), \\ \Pi_{\mathrm{PKE}}.\mathsf{Enc}(pk_{i^*}, m_2; \mathsf{G}(m_2)), K, i, j, M, M' \end{pmatrix} & i = i^*, j = i^*, \\
\mathsf{H}_4(m_1, m_2, K, i, j, M, M') & \text{otherwise.}
\end{cases}
\end{aligned}
\tag{49}
\]

In addition, game \(\mathbf{G}_9^b\) also modifies the definition of random oracles \(\mathsf{F}_{\mathsf{I}}\) and \(\mathsf{F}_{\mathsf{R}}\) as follows.

\[
\begin{aligned}
\mathsf{F}_{\mathsf{I}}(c, m, K, i, j, M, M') &= \begin{cases} \mathsf{F}_{\mathsf{I}}^1(c, \Pi_{\mathrm{PKE}}.\mathsf{Enc}(pk_{i^*}, m; \mathsf{G}(m)), K, i, j, M, M') & i = j = i^*, \\ \mathsf{F}_{\mathsf{I}}^2(c, m, K, i, j, M, M') & \text{otherwise,} \end{cases} \\
\mathsf{F}_{\mathsf{R}}(m, c, K, i, j, M, M') &= \begin{cases} \mathsf{F}_{\mathsf{R}}^1(\Pi_{\mathrm{PKE}}.\mathsf{Enc}(pk_{i^*}, m; \mathsf{G}(m)), c, K, i, j, M, M') & i = j = i^*, \\ \mathsf{F}_{\mathsf{R}}^2(m, c, K, i, j, M, M') & \text{otherwise.} \end{cases}
\end{aligned}
\tag{50}
\]

In the above definitions, \(\widetilde{\mathsf{H}}\), \(\mathsf{H}_1\), \(\mathsf{H}_2\), \(\mathsf{H}_3\), \(\mathsf{H}_4\), \(\mathsf{F}_{\mathsf{I}}^1\), \(\mathsf{F}_{\mathsf{I}}^2\), \(\mathsf{F}_{\mathsf{R}}^1\), and \(\mathsf{F}_{\mathsf{R}}^2\) are fresh random oracles cannot be directly accessed by the adversary \(\mathcal{A}\).

<!-- PDF page 79 -->

Notice that \(\mathsf{G}\) has been set as \(\mathsf{G}_{\text{good}}\) in games \(\mathbf{G}_8^b\) and \(\mathbf{G}_9^b\), where \(\mathsf{G}_{\text{good}}(m)\) is uniformly sampled from \(\mathcal{R}_{\text{good}}(pk_{i^*}, sk_{i^*}, m)\) for any \(m \in \mathcal{M}\). Hence, by the definition of \(\mathcal{R}_{\text{good}}(pk_{i^*}, sk_{i^*}, m)\) given in Eq. (42), we can conclude that the function \(g(\cdot) := \Pi_{\mathrm{PKE}}.\mathsf{Enc}(pk_{i^*}, \cdot; \mathsf{G}(\cdot))\) is an injective function. Thus, by the basic rules of random oracles, game \(\mathbf{G}_9^b\) is only a conceptual change and

\[
\Pr\left[1 \leftarrow \mathbf{G}_8^b\right] = \Pr\left[1 \leftarrow \mathbf{G}_9^b\right] .
\tag{51}
\]

**Game \(\mathbf{G}_{10}^b\):** This game is the same as \(\mathbf{G}_9^b\), except that it modifies the keys produced by \(\mathsf{DER}_{\mathsf{resp}}\) and \(\mathsf{DER}_{\mathsf{init}}\). For \(\mathsf{DER}_{\mathsf{resp}}(\mathsf{sID}, M)\), if \((\mathsf{sID}, M) \ne (s_{\mathsf{resp}}, \widetilde{M})\) and decryption of \(c_j\) succeeds, the key \(K_r\) is set to \(\widehat{\mathsf{H}}(m_i, m_j', K^*, i, j, M, M')\); for \(\mathsf{DER}_{\mathsf{init}}(\mathsf{sID}, M')\), if \((\mathsf{sID}, M') \ne (s_{\mathsf{init}}, \widetilde{M}')\) and decryption of \(c_i\) succeeds, the key \(K_i\) is set to \(\widehat{\mathsf{H}}(m_i', m_j, K', i, j, M, M')\).

Recall that outputting 1 in game \(\mathbf{G}_9^b\) guarantees the \(\mathsf{Flag}\) finally must be 0. In the following, we explain that the oracles \(\mathsf{DER}_{\mathsf{resp}}\) and \(\mathsf{DER}_{\mathsf{init}}\) cannot produce a key as \(\mathsf{H}(\cdots, \widetilde{M}, \widetilde{M}')\) under the condition that \(\mathsf{Flag} = 0\).

- For \(\mathsf{DER}_{\mathsf{resp}}\), \(\mathsf{Flag} = 0\) implies that its input \((\mathsf{sID}, M)\) and internally generated \(M'\) do not satisfy \((M, M') = (\widetilde{M}, \widetilde{M}')\), so this oracle cannot produce a key as \(\mathsf{H}(\cdots, \widetilde{M}, \widetilde{M}')\).
- For \(\mathsf{DER}_{\mathsf{init}}\), if its input \((\mathsf{sID}, M')\) satisfies \(M' \ne \widetilde{M}'\), it is obvious that this oracle cannot produce a key as \(\mathsf{H}(\cdots, \widetilde{M}, \widetilde{M}')\). Otherwise, the condition \(\mathsf{sID} \ne s_{\mathsf{init}}\) necessarily holds; nevertheless, \(\mathsf{Flag} = 0\) implies that the \(M\) generated by \(\mathsf{INIT}(\mathsf{sID})\) is guaranteed to be different from \(\widetilde{M}\), so this oracle still cannot produce a key as \(\mathsf{H}(\cdots, \widetilde{M}, \widetilde{M}')\).

In game \(\mathbf{G}_9^b\), we have modified the definition of \(\mathsf{H}\), which is replaced by \(\widehat{\mathsf{H}}\) if the \((M, M')\) of the input does not equal \((\widetilde{M}, \widetilde{M}')\). Hence, under the condition that the game outputting 1, \(\mathcal{A}\) cannot detect our modification in game \(\mathbf{G}_{10}^b\). Thus

\[
\Pr\left[1 \leftarrow \mathbf{G}_9^b\right] = \Pr\left[1 \leftarrow \mathbf{G}_{10}^b\right] .
\tag{52}
\]

**Game \(\mathbf{G}_{11}^b\):** This game is the same as \(\mathbf{G}_{10}^b\), except that it modifies the keys produced by \(\mathsf{DER}_{\mathsf{resp}}\) and \(\mathsf{DER}_{\mathsf{init}}\) as follows.

- For \(\mathsf{DER}_{\mathsf{resp}}(\mathsf{sID}, M)\), if \((\mathsf{sID}, M) \ne (s_{\mathsf{resp}}, \widetilde{M})\), \(j = i^*\), and \(i \ne i^*\) the key \(K_r\) is directly set to \(\mathsf{H}_2(m_i, c_j, K^*, i, j, M, M')\). Here \((j, i) = (\mathsf{holder}[\mathsf{sID}], \mathsf{peer}[\mathsf{sID}])\).
- For \(\mathsf{DER}_{\mathsf{resp}}(\mathsf{sID}, M)\), if \((\mathsf{sID}, M) \ne (s_{\mathsf{resp}}, \widetilde{M})\), \(j = i^*\), and \(i = i^*\) the key \(K_r\) is directly set to \(\mathsf{H}_3(c_i, c_j, K^*, i, j, M, M')\). Here \((j, i) = (\mathsf{holder}[\mathsf{sID}], \mathsf{peer}[\mathsf{sID}])\).
- For \(\mathsf{DER}_{\mathsf{init}}(\mathsf{sID}, M')\), if \((\mathsf{sID}, M') \ne (s_{\mathsf{init}}, \widetilde{M}')\), \(i = i^*\), and \(j \ne i^*\), the key \(K_i\) is directly set to \(\mathsf{H}_1(c_i, m_j, K', i, j, M, M')\). Here \((i, j) = (\mathsf{holder}[\mathsf{sID}], \mathsf{peer}[\mathsf{sID}])\).
- For \(\mathsf{DER}_{\mathsf{init}}(\mathsf{sID}, M')\), if \((\mathsf{sID}, M') \ne (s_{\mathsf{init}}, \widetilde{M}')\), \(i = i^*\), and \(j = i^*\), the key \(K_i\) is directly set to \(\mathsf{H}_3(c_i, c_j, K', i, j, M, M')\). Here \((i, j) = (\mathsf{holder}[\mathsf{sID}], \mathsf{peer}[\mathsf{sID}])\).

In this game, the secret key \(sk_{i^*}\) is no longer used to generate the final key \(K_r\) or \(K_i\).

<!-- PDF page 80 -->

In game \(\mathbf{G}_{10}^b\), the final key produced by \(\mathsf{DER}_{\mathsf{resp}}\) for the input \((\mathsf{sID}, M)\) where \(M = (\widetilde{pk}, c_j)\), \((\mathsf{sID}, M) \ne (s_{\mathsf{resp}}, \widetilde{M})\) and \(j = i^*\) is

\[
K_r = \left\{ \begin{array}{lll}
\mathsf{F}_{\mathsf{R}}^2(m_i, c_j, K^*, i, j, M, M') & j = i^*, i \ne i^*, c_j \text{ decryption fails} & (\textbf{Branch 1}), \\
\mathsf{H}_2(m_i, c_j, K^*, i, j, M, M') & j = i^*, i \ne i^*, c_j \text{ decryption succeeds} & (\textbf{Branch 2}), \\
\mathsf{F}_{\mathsf{R}}^1(c_i, c_j, K^*, i, j, M, M') & j = i^*, i = i^*, c_j \text{ decryption fails} & (\textbf{Branch 3}), \\
\mathsf{H}_3(c_i, c_j, K^*, i, j, M, M') & j = i^*, i = i^*, c_j \text{ decryption succeeds} & (\textbf{Branch 4}).
\end{array} \right.
\]

Similarly, the final key produced by \(\mathsf{DER}_{\mathsf{init}}\) in game \(\mathbf{G}_{10}^b\) for the input \((\mathsf{sID}, M')\) where \(M' = (c_i, c^*)\), \((\mathsf{sID}, M') \ne (s_{\mathsf{init}}, \widetilde{M}')\) and \(i = i^*\) is

\[
K_i = \left\{ \begin{array}{lll}
\mathsf{F}_{\mathsf{I}}^2(c_i, m_j, K', i, j, M, M') & i = i^*, j \ne i^*, c_i \text{ decryption fails} & (\textbf{Branch 5}), \\
\mathsf{H}_1(c_i, m_j, K', i, j, M, M') & i = i^*, j \ne i^*, c_i \text{ decryption succeeds} & (\textbf{Branch 6}), \\
\mathsf{F}_{\mathsf{I}}^1(c_i, c_j, K', i, j, M, M') & i = i^*, j = i^*, c_i \text{ decryption fails} & (\textbf{Branch 7}), \\
\mathsf{H}_3(c_i, c_j, K', i, j, M, M') & i = i^*, j = i^*, c_i \text{ decryption succeeds} & (\textbf{Branch 8}).
\end{array} \right.
\]

In the above equations, "\(c\) decryption fails" means \(\Pi_{\mathrm{PKE}}.\mathsf{Dec}(sk_{i^*}, c) = \bot\), or \(m := \Pi_{\mathrm{PKE}}.\mathsf{Dec}(sk_{i^*}, c) \ne \bot\) together with \(\Pi_{\mathrm{PKE}}.\mathsf{Enc}(pk_{i^*}, m; \mathsf{G}(m)) \ne c\). In contrast, "\(c\) decryption succeeds" means \(m := \Pi_{\mathrm{PKE}}.\mathsf{Dec}(sk_{i^*}, c) \ne \bot\) together with \(\Pi_{\mathrm{PKE}}.\mathsf{Enc}(pk_{i^*}, m; \mathsf{G}(m)) = c\).

We first focus on **Branch 1** and **2**, for which the inputs to \(\mathsf{F}_{\mathsf{R}}^2\) and \(\mathsf{H}_2\) are disjoint. Concretely, the input \(c_j\) to \(\mathsf{F}_{\mathsf{R}}^2\) always incurs decryption failure, while the input \(c_j\) to \(\mathsf{H}_2\) always decrypts correctly. Note that the adversary \(\mathcal{A}\) can only obtain outputs of \(\mathsf{H}_2\) by querying \(\mathsf{H}\) or \(\mathsf{CORRUPT}\), but by the definition of \(\mathsf{H}\) given in Eq. (48), Eq. (49), and the fact that \(\mathsf{G}\) is replaced by \(\mathsf{G}_{\text{good}}\), \(\mathcal{A}\) can never obtain \(\mathsf{H}_2(m, c, \cdots)\) where \(c\) incurs decryption failure. Furthermore, by the definition of \(\mathsf{DER}_{\mathsf{resp}}\), \(\mathsf{F}_{\mathsf{R}}^2\) is only used to generate a key when \(c_j\) fails decryption. Therefore, even if \(\mathcal{A}\) is allowed to query \(\mathsf{CORRUPT}\), it can never obtain \(\mathsf{F}_{\mathsf{R}}^2(m, c, \cdots)\) where \(c\) decrypts correctly. It follows that the input domain of \(\mathsf{F}_{\mathsf{R}}^2\) and \(\mathsf{H}_2\) are disjoint in game \(\mathbf{G}_{10}^b\). We can hence equivalently merge **Branch 1** and **2**: whenever \(j = i^*\) and \(i \ne i^*\), we directly set \(K_r := \mathsf{H}_2(m_i, c_j, K^*, i, j, M, M')\), removing the step that uses the secret key \(sk_{i^*}\) to verify whether \(c_j\) decrypts correctly. The analysis for **Branch 5** and **6** is analogous to that for **Branch 1** and **2**, and these two branches can also be merged with responses returned from \(\mathsf{H}_1\), again without relying on \(sk_{i^*}\).

We now turn to **Branch 3**, **4**, **7**, and **8**. First, the ciphertext \(c_i\) in **Branch 4** always decrypts correctly, since inside \(\mathsf{DER}_{\mathsf{resp}}\), \(c_i = \Pi_{\mathrm{PKE}}.\mathsf{Enc}(pk_{i^*}, m_i, \mathsf{G}(m_i))\) and the \(\mathsf{G}\) is replaced by \(\mathsf{G}_{\text{good}}\). Similarly, \(c_j\) in **Branch 8** is guaranteed to decrypt correctly, as the \(c_j\) used by \(\mathsf{DER}_{\mathsf{init}}\) is generated by \(\mathsf{INIT}\), where \(c_j = \Pi_{\mathrm{PKE}}.\mathsf{Enc}(pk_{i^*}, m_j, \mathsf{G}(m_j))\) and the \(\mathsf{G}\) is replaced by \(\mathsf{G}_{\text{good}}\). Observe that for the two ciphertexts \(c_i\) and \(c_j\) involved in **Branch 3** and **7**, at least one of them results in decryption failure. Consequently, the random oracle inputs for these two branches are disjoint from those of **Branch 4** and **8**. As for \(\mathsf{H}_3\), although \(\mathcal{A}\) can obtain outputs of \(\mathsf{H}_3\) by querying \(\mathsf{H}\) or \(\mathsf{CORRUPT}\), by the definition of \(\mathsf{H}\) given in Eq. (48), Eq. (49), and the fact that \(\mathsf{G}\) is replaced by \(\mathsf{G}_{\text{good}}\), \(\mathcal{A}\) can never obtain \(\mathsf{H}_3(c, c', \cdots)\) where either \(c\) or \(c'\) fails decryption. Regarding \(\mathsf{F}_{\mathsf{R}}^1\) and \(\mathsf{F}_{\mathsf{I}}^1\), \(\mathcal{A}\) can only learn their outputs indirectly by querying \(\mathsf{CORRUPT}\). From Eq. (50) and the definitions of \(\mathsf{DER}_{\mathsf{resp}}\) and \(\mathsf{DER}_{\mathsf{init}}\), any \(\mathsf{F}_{\mathsf{R}}^1(c, c')\) obtained by \(\mathcal{A}\) must satisfy that

<!-- PDF page 81 -->

\(c\) decrypts correctly while \(c'\) incurs decryption failure; in contrast, any \(\mathsf{F}_{\mathsf{I}}^{1}(c, c')\) obtained by \(\mathcal{A}\) must satisfy that \(c\) incurs decryption failure while \(c'\) decrypts correctly. This implies that the input domains of \(\mathsf{H}_3\) \(\mathsf{F}_{\mathsf{R}}^{1}\) and \(\mathsf{F}_{\mathsf{I}}^{1}\) are pairwise disjoint in game \(\mathbf{G}_{\mathbf{10}}^{b}\). We can hence equivalently merge **Branch 3**, **4**, **7**, and **8**: we directly use \(\mathsf{H}_3\) to generate \(K_r\) or \(K_i\) when \(i = j = i^*\), removing the step that uses \(sk_{i^*}\) to verify whether \(c_i\) and \(c_j\) decrypts correctly. Combining the above analysis for **Branch 1** to **8**, \(K_r\) and \(K_i\) can be equivalently generated as follows:

\[
\begin{aligned}
K_r &= \begin{cases} \mathsf{H}_2(m_i, c_j, K^*, i, j, M, M') & j = i^*, i \neq i^*, \\ \mathsf{H}_3(c_i, c_j, K^*, i, j, M, M') & j = i^*, i = i^*, \end{cases} \\
K_i &= \begin{cases} \mathsf{H}_1(c_i, m_j, K', i, j, M, M') & i = i^*, j \neq i^*, \\ \mathsf{H}_3(c_i, c_j, K', i, j, M, M') & i = i^*, j = i^*. \end{cases}
\end{aligned}
\]

This exactly matches the construction of game \(\mathbf{G}_{\mathbf{11}}^{b}\), leading to

\[
\Pr\left[1 \leftarrow \mathbf{G}_{\mathbf{10}}^{b}\right] = \Pr\left[1 \leftarrow \mathbf{G}_{\mathbf{11}}^{b}\right]. \tag{53}
\]

**Game \(\mathbf{G}_{\mathbf{12}}^{b}\):** In this game, we switch back to using \(\mathsf{G} \xleftarrow{\$} \mathrm{Fcs}[\mathcal{M}, \mathcal{R}]\) instead of \(\mathsf{G}_{\text{good}}\). With the same analysis of the game hop \(\mathbf{G}_{\mathbf{7}}^{b}\) to \(\mathbf{G}_{\mathbf{8}}^{b}\), we have

\[
\left\lvert \Pr[1 \leftarrow \mathbf{G}_{\mathbf{11}}^{b}] - \Pr[1 \leftarrow \mathbf{G}_{\mathbf{12}}^{b}] \right\rvert \le q_{\mathsf{G}} \cdot \delta_{\mathrm{P}}. \tag{54}
\]

**Game \(\mathbf{G}_{\mathbf{13}}^{b}\):** This game is the same as \(\mathbf{G}_{\mathbf{12}}^{b}\), except that in \(\mathsf{Session}(i^*, j^*)\) it replaces \(\mathsf{G}(m_i^*)\) by \(r^*\) and directly sets \(K_{\mathsf{resp}} = K_{\mathsf{init}} := k^*\). where \(r^*\) (resp. \(k^*\)) is a fresh uniformly random value in \(\mathcal{R}\) (resp. \(\mathcal{K}\)) sampled at the game begining. The \(\mathsf{Session}(i^*, j^*)\) of game \(\mathbf{G}_{\mathbf{13}}^{b}\) is clearly described in Fig. 11.

The definition of \(\mathsf{H}\) in these two games is shown in Eq. (48) and Eq. (49). Thus, the \(K_{\mathsf{resp}}\) and \(K_{\mathsf{init}}\) computed by \(\mathsf{Session}(i^*, j^*)\) in game \(\mathbf{G}_{\mathbf{12}}^{b}\) is actually \(\widetilde{\mathsf{H}}(m_{i^*}, m_{j^*}, K^*, i^*, j^*, \widetilde{M}, \widetilde{M'})\). Based on the basic properties of the random oracle, games \(\mathbf{G}_{\mathbf{12}}^{b}\) and \(\mathbf{G}_{\mathbf{13}}^{b}\) are equivalent as long as the following event does not occur.

\[
\mathsf{Bad}_{m_{i^*}}^{b}: \text{During the runing of } \mathbf{G}_{\mathbf{13}}^{b}, \mathsf{G} \text{ is ever queried with } m_{i^*} \text{ or } \widetilde{\mathsf{H}} \text{ is ever queried with } (m_{i^*}, \cdots).
\]

As for the probability \(\Pr[\mathsf{Bad}_{m_{i^*}}^{b}]\), we first construt a OW-CPA adversary \(\mathcal{B}_b\) (\(b \in \{0, 1\}\)) against \(\mathit{\Pi}_{\mathrm{PKE}}\) as follows, and then bound \(\Pr[\mathsf{Bad}_{m_{i^*}}^{b}]\) by using \(\mathcal{B}_b\)'s advantage.

- The input of \(\mathcal{B}_b\) is \((pk_{i^*}, c_{i^*})\), where \(pk_{i^*}\) is the public key and \(c_{i^*}\) is the challenge ciphertext.
- \(\mathcal{B}_b\) runs game \(\mathbf{G}_{\mathbf{13}}^{b}\), simulates the random oracles on-th-fly.
- When running \(\mathsf{Session}(i^*, j^*)\), \(\mathcal{B}_b\) replaces the \((pk_{i^*}, c_{i^*})\) generated there by its own input.
- After \(\mathcal{A}\) returns its output \(b'\), \(\mathcal{B}_b\) uniformly samples an element from the record lists of the random oracles \(\widetilde{\mathsf{H}}\) and \(\mathsf{G}\), which we denote as \((m, \cdots)\), and then returns \(m\) as its final output.

<!-- PDF page 82 -->

We stress that although \(\mathcal{B}_b\) dose not have the secret key \(sk_{i^*}\) corresponding to \(pk_{i^*}\), it can still run game \(\mathbf{G}_{\mathbf{13}}^{b}\) normally, as the computations of this game no longer require \(sk_{i^*}\). Obviously, for any \(b \in \{0, 1\}\), the running time of \(\mathcal{B}_b\) is roughly the same as those of \(\mathcal{A}\), and \(\mathsf{Bad}_{m_{i^*}}^{b}\) occurring implies that \(\mathcal{B}_b\) has an advantage at least \(1/(q_{\mathsf{H}} + q_{\mathsf{G}})\) to successfully guess the plaintext \(m_{i^*}\) of \(c_{i^*}\). Thus, we have

\[
\begin{aligned}
\left\lvert \Pr[1 \leftarrow \mathbf{G}_{\mathbf{12}}^{b}] - \Pr[1 \leftarrow \mathbf{G}_{\mathbf{13}}^{b}] \right\rvert &\le \Pr\left[\mathsf{Bad}_{m_{i^*}}^{b}\right] \\
&\le (q_{\mathsf{H}} + q_{\mathsf{G}}) \cdot \mathrm{Adv}_{\mathit{\Pi}_{\mathrm{PKE}}}^{\text{OW-CPA}}(\mathcal{B}_b).
\end{aligned} \tag{55}
\]

**Game \(\mathbf{G}_{\mathbf{14}}^{b}\):** This game is the same as \(\mathbf{G}_{\mathbf{13}}^{b}\), except that the oracle \(\mathsf{TEST}\) directly sets \(K_0^*\) as \(k^*\), rather than \(\mathsf{sKey}[\mathsf{sID}^*]\). Since outputting 1 in game \(\mathbf{G}_{\mathbf{13}}^{b}\) guarantees \(\{s_{\mathsf{init}}, s_{\mathsf{resp}}\} = \{\mathsf{sID}^*\} \cup \mathfrak{M}(\mathsf{sID}^*)\) and \((i^*, j^*) = (\mathsf{holder}[s_{\mathsf{init}}], \mathsf{peer}[s_{\mathsf{init}}])\), the \(K_0^*\) in game \(\mathbf{G}_{\mathbf{13}}^{b}\) is also \(k^*\) if it finally outputs 1. Thus, game \(\mathbf{G}_{\mathbf{14}}^{b}\) is only a conceptual change and

\[
\Pr\left[1 \leftarrow \mathbf{G}_{\mathbf{13}}^{b}\right] = \Pr\left[1 \leftarrow \mathbf{G}_{\mathbf{14}}^{b}\right]. \tag{56}
\]

**Game \(\mathbf{G}_{\mathbf{15}}^{b}\):** This game is the same as \(\mathbf{G}_{\mathbf{14}}^{b}\), except that in \(\mathsf{Session}(i^*, j^*)\) it sets \(K_{\mathsf{resp}} = K_{\mathsf{init}} := 0\). The \(\mathsf{Session}(i^*, j^*)\) of game \(\mathbf{G}_{\mathbf{15}}^{b}\) is clearly described in Fig. 11. Similar to the above game hop, since outputting 1 in game \(\mathbf{G}_{\mathbf{14}}^{b}\) guarantees \(\{s_{\mathsf{init}}, s_{\mathsf{resp}}\} = \{\mathsf{sID}^*\} \cup \mathfrak{M}(\mathsf{sID}^*)\) and \(\mathsf{sID}^*\) is fresh, the adversary \(\mathcal{A}\) never queries \(\mathsf{REVEAL}\) with \(s_{\mathsf{init}}\) or \(s_{\mathsf{resp}}\) to get the \(K_{\mathsf{init}}\) or \(K_{\mathsf{resp}}\) if the game finally outputs 1, and thus \(\mathcal{A}\) cannot detect our change in game \(\mathbf{G}_{\mathbf{15}}^{b}\). Therefore, we have

\[
\Pr\left[1 \leftarrow \mathbf{G}_{\mathbf{14}}^{b}\right] = \Pr\left[1 \leftarrow \mathbf{G}_{\mathbf{15}}^{b}\right]. \tag{57}
\]

In game \(\mathbf{G}_{\mathbf{15}}^{b}\), \(K_0^*\) and \(K_1^*\) are both uniformly random values in \(\mathcal{K}\), and thus

\[
\Pr\left[1 \leftarrow \mathbf{G}_{\mathbf{15}}^{0}\right] = \Pr\left[1 \leftarrow \mathbf{G}_{\mathbf{15}}^{1}\right]. \tag{58}
\]

At this point, by combining Eq. (34) to Eq. (41), Eq. (47), Eq. (51) to Eq. (58), and folding adversaries \(\mathcal{B}_0\) and \(\mathcal{B}_1\) into one adversary \(\mathcal{B}\), we obtain

\[
\begin{aligned}
\textbf{Case 2} \le{}& 2S \cdot \gamma(\mathit{\Pi}_{\mathrm{PKE}}.\mathsf{Enc}) + 2S^3 N^2 \cdot \left(\gamma(\mathit{\Pi}_{\mathrm{KEM}}.\mathsf{KeyGen}) + \gamma(\mathit{\Pi}_{\mathrm{KEM}}.\mathsf{Encap})\right) \\
&+ 4S^2 N^2 (q_{\mathsf{G}} + 1) \cdot \delta_{\mathrm{P}} + 2S^2 N^2 \cdot \delta_{\mathrm{K}} + \frac{2S^2 N^2 (q_{\mathsf{R}} + q_{\mathsf{I}})}{\lvert \mathcal{M} \rvert} \\
&+ 2S^2 N^2 (q_{\mathsf{G}} + q_{\mathsf{H}}) \cdot \mathrm{Adv}_{\mathit{\Pi}_{\mathrm{PKE}}}^{\text{OW-CPA}}(\mathcal{B}).
\end{aligned}
\]

This completes the proof of Lemma 5. \(\square\)

<!-- PDF page 83 -->

### A.3 Proof of Lemma 6

*Proof.* To prove this lemma, we introduce a sequence of games \(\mathbf{G}_{\mathbf{0}}^{b}\) to \(\mathbf{G}_{\mathbf{13}}^{b}\) (\(b \in \{0, 1\}\)) as shown in Fig. 13. In these games, \(\mathsf{H}_{\mathsf{init}}\), \(\mathsf{H}_{\mathsf{resp}}\), \(\mathsf{G}\), and \(\mathsf{H}\) are random oraces, and the adversary \(\mathcal{A}\) can also query a set of oracles \(\mathcal{O}_{\mathrm{AKE}} = \{\mathsf{EST}, \mathsf{INIT}, \mathsf{DER}_{\mathsf{resp}}, \mathsf{DER}_{\mathsf{init}}, \mathsf{REVEAL}, \mathsf{REV\text{-}STATE}, \mathsf{CORRUPT}, \mathsf{TEST}\}\).

**Game \(\mathbf{G}_{\mathbf{0}}^{b}\):** This game is the same as \(\mathsf{KeyIND}_{\mathit{\Pi}_{\mathrm{AKE}}}^{\mathcal{A}, b}\) (Fig. 4), except that it additionally checks whether \(\mathfrak{M}(\mathsf{sID}^*) = \varnothing \land \mathsf{role}[\mathsf{sID}^*] = \mathsf{initiator}\) occurs, and directly returns 0 if this check fails. Thus,

\[
\Pr\left[1 \leftarrow \mathbf{G}_{\mathbf{0}}^{b}\right] = \Pr\left[1 \leftarrow \mathsf{KeyIND}_{\mathit{\Pi}_{\mathrm{AKE}}}^{\mathcal{A}, b} \land \mathfrak{M}(\mathsf{sID}^*) = \varnothing \land \mathsf{role}[\mathsf{sID}^*] = \mathsf{initiator}\right]. \tag{59}
\]

**Game \(\mathbf{G}_{\mathbf{1}}^{b}\):** This game is the same as \(\mathbf{G}_{\mathbf{1}}^{b}\), except that at the very beginning, it uniformly samples a session \(s_{\mathsf{init}}\) from \(\{1, \ldots, S\}\) and an index \(j^*\) from \(\{1, \ldots, N\}\), and checks whether \(\mathsf{sID}^* = s_{\mathsf{init}}\) and \(\mathsf{peer}(\mathsf{sID}^*) = j^*\) at the end. If such check fails, game \(\mathbf{G}_{\mathbf{1}}^{b}\) directly returns 0.

In game \(\mathbf{G}_{\mathbf{1}}^{b}\), we make a random guess at the beginning, hoping to directly obtain \(\mathsf{sID}^*\) and \(\mathsf{peer}(\mathsf{sID}^*)\) (i.e., the \(s_{\mathsf{init}}\) and \(j^*\)). This guessing step is necessary; with it, we can embed the challenge ciphertext of \(\mathit{\Pi}_{\mathrm{PKE}}\) into the computation of \(\mathsf{INIT}(s_{\mathsf{init}})\). As for the difference between games \(\mathbf{G}_{\mathbf{0}}^{b}\) and \(\mathbf{G}_{\mathbf{1}}^{b}\), we have

\[
\Pr\left[1 \leftarrow \mathbf{G}_{\mathbf{0}}^{b}\right] = SN \cdot \Pr\left[1 \leftarrow \mathbf{G}_{\mathbf{1}}^{b}\right]. \tag{60}
\]

**Game \(\mathbf{G}_{\mathbf{2}}^{b}\):** This game is the same as \(\mathbf{G}_{\mathbf{1}}^{b}\), except that it introduces a new procedure \(\mathsf{Challenge}(s_{\mathsf{init}}, j^*)\) and modifies the computations of \(\mathsf{INIT}\) according to the internal random values generated by \(\mathsf{Challenge}(s_{\mathsf{init}}, j^*)\), as detailed below:

- \(\mathsf{Challenge}(s_{\mathsf{init}}, j^*)\) honestly simulates the first phase of the session \(\mathsf{sID}^*\), namly the execution of \(\mathsf{INIT}(\mathsf{sID}^*)\) with responder \(\mathsf{P}_{j^*}\). Specifically, it samples \(m_{j^*} \xleftarrow{\$} \mathcal{M}\), \((\widetilde{pk}^*, \widetilde{sk}^*) \leftarrow \mathit{\Pi}_{\mathrm{KEM}}.\mathsf{KeyGen}\), computes \(c_{j^*} := \mathit{\Pi}_{\mathrm{PKE}}.\mathsf{Enc}(pk_{j^*}, m_{j^*}; \mathsf{G}(m_{j^*}))\), and finally sets \(\widetilde{M} := (\widetilde{pk}^*, c_{j^*})\).
- For \(\mathsf{INIT}\), if the input is \(s_{\mathsf{init}}\), it sets \((\mathsf{sent}[s_{\mathsf{init}}], \mathsf{st}[s_{\mathsf{init}}]) := (\widetilde{M}, (\widetilde{M}, \widetilde{sk}^*, m_{j^*}))\) and returns \(\widetilde{M}\).

For all remaining input, \(\mathsf{INIT}\) is in accordance with the specification given in Fig. 4.

In game \(\mathbf{G}_{\mathbf{2}}^{b}\), we simulate \(\mathsf{INIT}(\mathsf{sID}^*)\) in advance by executing \(\mathsf{Challenge}(s_{\mathsf{init}}, j^*)\). We then perform checks on the inputs of \(\mathsf{INIT}\), and insert certain random values generated during this simulation into the lists \(\mathsf{sent}\) and \(\mathsf{st}\). Since outputting 1 in both \(\mathbf{G}_{\mathbf{1}}^{b}\) and \(\mathbf{G}_{\mathbf{2}}^{b}\) guarantees \(\mathsf{sID}^* = s_{\mathsf{init}}\) and \(\mathsf{peer}(\mathsf{sID}^*) = j^*\), the computation of \(\mathsf{INIT}(\mathsf{sID}^*)\) in \(\mathbf{G}_{\mathbf{1}}^{b}\) is equivalent to that simulated by \(\mathsf{Challenge}(s_{\mathsf{init}}, j^*)\) in \(\mathbf{G}_{\mathbf{2}}^{b}\). Meanwhile, \(\mathbf{G}_{\mathbf{2}}^{b}\) appropriately inserts corresponding random values into the lists \(\mathsf{sent}\) and \(\mathsf{st}\). As a result, the modifications introduced in \(\mathbf{G}_{\mathbf{2}}^{b}\) relative to \(\mathbf{G}_{\mathbf{1}}^{b}\) do not change the adversary's view under the condition that the game outputs 1, thus,

\[
\Pr\left[1 \leftarrow \mathbf{G}_{\mathbf{1}}^{b}\right] = \Pr\left[1 \leftarrow \mathbf{G}_{\mathbf{2}}^{b}\right]. \tag{61}
\]

<!-- PDF page 84 -->

**GAMES \(\mathbf{G}_{\mathbf{0}}^{b}\)-\(\mathbf{G}_{\mathbf{13}}^{b}\)** \((b \in \{0, 1\})\)

1, \(cnt := 0\), \(\mathsf{sID}^* := 0\) \
2, \(\mathsf{H}_{\mathsf{init}}\), \(\mathsf{H}_{\mathsf{resp}}\), \(\mathsf{H} \xleftarrow{\$} \mathrm{Fcs}[\{0, 1\}^*, \mathcal{K}]\), \(\mathsf{G} \xleftarrow{\$} \mathrm{Fcs}[\mathcal{M}, \mathcal{R}]\) \
&emsp;\(s_{\mathsf{init}} \xleftarrow{\$} \{1, \ldots, S\}\) //\(\mathbf{G}_{\mathbf{1}}^{b}\)-\(\mathbf{G}_{\mathbf{13}}^{b}\) \
&emsp;\(j^* \xleftarrow{\$} \{1, \ldots, N\}\) //\(\mathbf{G}_{\mathbf{1}}^{b}\)-\(\mathbf{G}_{\mathbf{13}}^{b}\) \
&emsp;\(\mathsf{G} := \mathsf{G}_{\text{good}}\) //\(\mathbf{G}_{\mathbf{5}}^{b}\)-\(\mathbf{G}_{\mathbf{7}}^{b}\) \
&emsp;\(k^* \xleftarrow{\$} \mathcal{K}\) //\(\mathbf{G}_{\mathbf{10}}^{b}\)-\(\mathbf{G}_{\mathbf{13}}^{b}\) \
&emsp;\(r^* \xleftarrow{\$} \mathcal{R}\) //\(\mathbf{G}_{\mathbf{11}}^{b}\)-\(\mathbf{G}_{\mathbf{13}}^{b}\) \
3, **for** \(i \in \{1, \ldots, N\}\) \
&emsp;&emsp;\((pk_i, sk_i) \leftarrow \mathit{\Pi}_{\mathrm{PKE}}.\mathsf{KeyGen}\), \(s_i \xleftarrow{\$} \mathcal{M}\) \
&emsp;&emsp;\(sk_i' := (sk_i, s_i)\), \(crp[i] := \textbf{false}\) \
&emsp;**end for** \
&emsp;**run** \(\mathsf{Challenge}(s_{\mathsf{init}}, j^*)\) //\(\mathbf{G}_{\mathbf{2}}^{b}\)-\(\mathbf{G}_{\mathbf{13}}^{b}\) \
4, \(b' \leftarrow \mathcal{A}^{\mathcal{O}_{\mathrm{AKE}}, \mathsf{H}_{\mathsf{init}}, \mathsf{H}_{\mathsf{resp}}, \mathsf{G}, \mathsf{H}}(pk_1, \ldots, pk_N)\) \
5, **if** \(\mathsf{sID}^*\) is not fresh, **return** 0 \
&emsp;**if** \(\mathfrak{M}(\mathsf{sID}^*) \neq \varnothing \lor \mathsf{role}[\mathsf{sID}^*] = \mathsf{responder}\), **return** 0 //\(\mathbf{G}_{\mathbf{0}}^{b}\)-\(\mathbf{G}_{\mathbf{13}}^{b}\) \
&emsp;**if** \(\mathsf{sID}^* \neq s_{\mathsf{init}} \lor \mathsf{peer}[\mathsf{sID}^*] \neq j^*\), **return** 0 //\(\mathbf{G}_{\mathbf{1}}^{b}\)-\(\mathbf{G}_{\mathbf{13}}^{b}\) \
6, **return** \(b'\)

\(\mathsf{DER}_{\mathsf{resp}}(\mathsf{sID}, M)\)

1, **if** \(\mathsf{holder}[\mathsf{sID}] = \bot \lor \mathsf{sKey}[\mathsf{sID}] \neq \bot\) \
&emsp;\(\lor\ \mathsf{role}[\mathsf{sID}] = \mathsf{initiator}\), **return** \(\bot\) \
2, \(\mathsf{role}[\mathsf{sID}] := \mathsf{responder}\) \
3, \((j, i) := (\mathsf{holder}[\mathsf{sID}], \mathsf{peer}[\mathsf{sID}])\) \
&emsp;**Parse** \(M\) **as** \((\widetilde{pk}, c_j)\) \
&emsp;\(m_i \xleftarrow{\$} \mathcal{M}\), \(c_i := \mathit{\Pi}_{\mathrm{PKE}}.\mathsf{Enc}(pk_i, m_i; \mathsf{G}(m_i))\) \
&emsp;\((\widetilde{c}, K^*) = \mathit{\Pi}_{\mathrm{KEM}}.\mathsf{Encap}(\widetilde{pk})\), \(M' := (c_i, \widetilde{c})\) \
&emsp;\((\mathsf{sent}[\mathsf{sID}], \mathsf{rece}[\mathsf{sID}]) := (M', M)\) \
&emsp;**if** \(\mathsf{sID}\) and \(s_{\mathsf{init}}\) are matching //\(\mathbf{G}_{\mathbf{9}}^{b}\)-\(\mathbf{G}_{\mathbf{13}}^{b}\) \
&emsp;&emsp;\(K_r \xleftarrow{\$} \mathcal{K}\) //\(\mathbf{G}_{\mathbf{9}}^{b}\)-\(\mathbf{G}_{\mathbf{13}}^{b}\) \
&emsp;**if** \(j = j^*\), \(i \neq j^*\), \(K_r := \mathsf{H}_2(m_i, c_j, K^*, i, j, M, M')\) //\(\mathbf{G}_{\mathbf{7}}^{b}\)-\(\mathbf{G}_{\mathbf{13}}^{b}\) \
&emsp;**if** \(j = j^*\), \(i = j^*\), \(K_r := \mathsf{H}_3(c_i, c_j, K^*, i, j, M, M')\) //\(\mathbf{G}_{\mathbf{7}}^{b}\)-\(\mathbf{G}_{\mathbf{13}}^{b}\) \
&emsp;\(m_j' := \mathit{\Pi}_{\mathrm{PKE}}.\mathsf{Dec}(sk_j)\) \
&emsp;**if** \(m_j' = \bot \lor \mathit{\Pi}_{\mathrm{PKE}}.\mathsf{Enc}(pk_j, m_j; \mathsf{G}(m_j')) \neq c_j\) \
&emsp;&emsp;\(K_r := \mathsf{H}_{\mathsf{resp}}(s_j, m_i, c_j, K^*, i, j, M, M')\) \
&emsp;&emsp;**if** \(j = j^*\), \(K_r := \mathsf{F}_{\mathsf{R}}(m_i, c_j, K^*, i, j, M, M')\) //\(\mathbf{G}_{\mathbf{4}}^{b}\)-\(\mathbf{G}_{\mathbf{13}}^{b}\) \
&emsp;**else** \(K_r := \mathsf{H}(m_i, m_j', K^*, i, j, M, M')\) \
&emsp;\(\mathsf{sKey}[\mathsf{sID}] := K_i\) \
&emsp;**return** \(M'\)

\(\mathsf{Challenge}(s_{\mathsf{init}}, j^*)\)

1, \(m_{j^*} \xleftarrow{\$} \mathcal{M}\) \
2, \(c_{j^*} := \mathit{\Pi}_{\mathrm{PKE}}.\mathsf{Enc}(pk_{j^*}, m_{j^*}; \mathsf{G}(m_{j^*}))\) \
&emsp;\(c_{j^*} := \mathit{\Pi}_{\mathrm{PKE}}.\mathsf{Enc}(pk_{j^*}, m_{j^*}; r^*)\) //\(\mathbf{G}_{\mathbf{11}}^{b}\)-\(\mathbf{G}_{\mathbf{13}}^{b}\) \
3, \((\widetilde{pk}^*, \widetilde{sk}^*) \leftarrow \mathit{\Pi}_{\mathrm{KEM}}.\mathsf{KeyGen}\), \(\widetilde{M} := (\widetilde{pk}^*, c_{j^*})\)

\(\mathsf{INIT}(\mathsf{sID})\)

1, **if** \(\mathsf{holder}[\mathsf{sID}] = \bot \lor \mathsf{sent}[\mathsf{sID}] \neq \bot\), **return** \(\bot\) \
2, \(\mathsf{role}[\mathsf{sID}] := \mathsf{initiator}\) \
3, **if** \(\mathsf{sID} = s_{\mathsf{init}}\) //\(\mathbf{G}_{\mathbf{2}}^{b}\)-\(\mathbf{G}_{\mathbf{13}}^{b}\) \
&emsp;&emsp;\((\mathsf{sent}[s_{\mathsf{init}}], \mathsf{st}[s_{\mathsf{init}}]) := (\widetilde{M}, (\widetilde{M}, \widetilde{sk}^*, m_{j^*}))\) //\(\mathbf{G}_{\mathbf{2}}^{b}\) \
&emsp;&emsp;\((\mathsf{sent}[s_{\mathsf{init}}], \mathsf{st}[s_{\mathsf{init}}]) := (\widetilde{M}, (\widetilde{M}, \widetilde{sk}^*, 0))\) //\(\mathbf{G}_{\mathbf{3}}^{b}\)-\(\mathbf{G}_{\mathbf{13}}^{b}\) \
&emsp;&emsp;**return** \(\widetilde{M}\) \
&emsp;**else** \
&emsp;&emsp;\((i, j) := (\mathsf{holder}[\mathsf{sID}], \mathsf{peer}[\mathsf{sID}])\) \
&emsp;&emsp;\((M, st) \leftarrow \mathsf{GC\text{-}AKE.Init}(sk_i, pk_j)\) \
&emsp;&emsp;\((\mathsf{sent}[\mathsf{sID}], \mathsf{st}[\mathsf{sID}]) := (M, st)\) \
&emsp;&emsp;**return** \(M\)

\(\mathsf{DER}_{\mathsf{init}}(\mathsf{sID}, M')\)

1, **if** \(\mathsf{holder}[\mathsf{sID}] = \bot \lor \mathsf{st}[\mathsf{sID}] = \bot \lor \mathsf{sKey}[\mathsf{sID}] \neq \bot\) \
&emsp;&emsp;**return** \(\bot\) \
2, \((i, j) := (\mathsf{holder}[\mathsf{sID}], \mathsf{peer}[\mathsf{sID}])\) \
&emsp;**Parse** \(\mathsf{st}[\mathsf{sID}]\) **as** \((M = (\widetilde{pk}, c_j), \widetilde{sk}, m_j)\) \
&emsp;**if** \(\mathsf{sID} \neq s_{\mathsf{init}}\), \(\widetilde{pk} = \widetilde{pk}^*\); \(K_i \xleftarrow{\$} \mathcal{K}\) //\(\mathbf{G}_{\mathbf{9}}^{b}\)-\(\mathbf{G}_{\mathbf{13}}^{b}\) \
&emsp;**if** \(\mathsf{sID} = s_{\mathsf{init}}\), \(m_j := m_{j^*}\) //\(\mathbf{G}_{\mathbf{3}}^{b}\)-\(\mathbf{G}_{\mathbf{9}}^{b}\) \
&emsp;**if** \(\mathsf{sID} = s_{\mathsf{init}}\), \(K_i := k^*\) //\(\mathbf{G}_{\mathbf{10}}^{b}\)-\(\mathbf{G}_{\mathbf{13}}^{b}\) \
&emsp;**if** \(\mathsf{sID} = s_{\mathsf{init}}\), \(K_i := 0\) //\(\mathbf{G}_{\mathbf{13}}^{b}\) \
&emsp;\(\mathsf{rece}[\mathsf{sID}] := M'\) \
&emsp;**if** \(\mathsf{sID} = s_{\mathsf{init}}\), \(s_{\mathsf{init}}\) has a match; \(K_i \xleftarrow{\$} \mathcal{K}\) //\(\mathbf{G}_{\mathbf{9}}^{b}\)-\(\mathbf{G}_{\mathbf{13}}^{b}\) \
&emsp;**Parse** \(M'\) **as** \((c_i, \widetilde{c})\) \
&emsp;**if** \(i = j^*\), \(j \neq j^*\), \(K_i := \mathsf{H}_1(c_i, m_j, K', i, j, M, M')\) //\(\mathbf{G}_{\mathbf{7}}^{b}\)-\(\mathbf{G}_{\mathbf{13}}^{b}\) \
&emsp;**if** \(i = j^*\), \(j = j^*\), \(K_i := \mathsf{H}_3(c_i, c_j, K', i, j, M, M')\) //\(\mathbf{G}_{\mathbf{7}}^{b}\)-\(\mathbf{G}_{\mathbf{13}}^{b}\) \
&emsp;\(m_i' := \mathit{\Pi}_{\mathrm{PKE}}.\mathsf{Dec}(sk_i, c_i)\) \
&emsp;\(K' := \mathit{\Pi}_{\mathrm{KEM}}.\mathsf{Decap}(\widetilde{sk}, \widetilde{c})\) \
&emsp;**if** \(m_i' = \bot \lor \mathit{\Pi}_{\mathrm{PKE}}.\mathsf{Enc}(pk_i, m_i'; \mathsf{G}(m_i')) \neq c_i\) \
&emsp;&emsp;\(K_i := \mathsf{H}_{\mathsf{init}}(s_i, c_i, m_j, \widetilde{c}, i, j, M, M')\) \
&emsp;&emsp;**if** \(i = j^*\), \(K_i := \mathsf{F}_{\mathsf{I}}(c_i, m_j, \widetilde{c}, i, j, M, M')\) //\(\mathbf{G}_{\mathbf{4}}^{b}\)-\(\mathbf{G}_{\mathbf{13}}^{b}\) \
&emsp;**else** \(K_i := \mathsf{H}(m_i', m_j, K', i, j, M, M')\) \
&emsp;\(\mathsf{sKey}[\mathsf{sID}] := K_i\)

\(\mathsf{TEST}(\mathsf{sID})\) //only one query

1, \(\mathsf{sID}^* := \mathsf{sID}\) //test session's id \
2, **if** \(\mathsf{sKey}[\mathsf{sID}^*] = \bot\), **return** \(\bot\) \
3, \(K_0^* := \mathsf{sKey}[\mathsf{sID}^*]\), \(K_1^* \xleftarrow{\$} \mathcal{K}\) \
&emsp;\(K_0^* := k^*\), \(K_1^* \xleftarrow{\$} \mathcal{K}\) //\(\mathbf{G}_{\mathbf{12}}^{b}\)-\(\mathbf{G}_{\mathbf{13}}^{b}\) \
4, **return** \(K_b^*\)

\(\mathsf{CORRUPT}(i \in \{1, \ldots, N\})\)

\(crp[i] := \textbf{true}\) \
**if** \(i = j^*\), **return** 0 //\(\mathbf{G}_{\mathbf{3}}^{b}\)-\(\mathbf{G}_{\mathbf{13}}^{b}\) \
**return** \((sk_i, s_i)\)

**Fig. 13:** Games \(\mathbf{G}_{\mathbf{0}}^{b}\) to \(\mathbf{G}_{\mathbf{13}}^{b}\) used in the proof of Lemma 6. Here for brevity, we only list the oracles \(\mathsf{TEST}\), \(\mathsf{CORRUPT}\), \(\mathsf{INIT}\), \(\mathsf{DER}_{\mathsf{resp}}\) and \(\mathsf{DER}_{\mathsf{init}}\) that need to be modified in our game sequence. The definitions of all other unlisted oracles are identical to those given in Fig. 4.

<!-- PDF page 85 -->

**Game \(\mathbf{G}_{\mathbf{3}}^{b}\):** Compared with \(\mathbf{G}_{\mathbf{2}}^{b}\), this game has three changes: the oracle CORRUPT directly returns 0 for the input \(j^*\); the \(\mathsf{st}[s_{\mathsf{init}}]\) is replaced by \((\widetilde{M}, \widetilde{sk}^*, 0)\); for \(\mathsf{DER}_{\mathsf{init}}(\mathsf{sID}, M')\), if \(\mathsf{sID} = s_{\mathsf{init}}\), the \(m_j\) parsed from \(\mathsf{st}[\mathsf{sID}]\) is replaced by \(m_j^*\).

Notice that outputting 1 in game \(\mathbf{G}_{\mathbf{2}}^{b}\) ensures \(\mathfrak{M}(\mathsf{sID}^*) = \varnothing\), \(\mathsf{role}[\mathsf{sID}^*] = \mathsf{initiator}\), \(\mathsf{sID}^* = s_{\mathsf{init}}\), \(\mathsf{peer}(\mathsf{sID}^*) = j^*\), and \(\mathsf{sID}^*\) is fresh. Therefore, by Definition 11, the game outputting 1 implies that the adversary \(\mathcal{A}\) never queries CORRUPT with \(j^*\) to get the long-term secret key \(sk_{j^*}\), and never obtains the value \(m_{j^*}\) stored in the internal state \(\mathsf{st}[s_{\mathsf{init}}]\). That is to say, under the condition that the game outputting 1, \(\mathcal{A}\) cannot detect our modification to CORRUPT and \(\mathsf{st}[s_{\mathsf{init}}]\). Thus

\[
\Pr\left[1 \leftarrow \mathbf{G}_{\mathbf{2}}^{b}\right] = \Pr\left[1 \leftarrow \mathbf{G}_{\mathbf{3}}^{b}\right]. \tag{62}
\]

We point out that the third changes made in \(\mathbf{G}_{\mathbf{3}}^{b}\) serves to maintain consistency of \(\mathsf{DER}_{\mathsf{init}}\). Although \(\mathcal{A}\) is unable to obtain the \(m_{j^*}\) stored in \(\mathsf{st}[s_{\mathsf{init}}]\), \(\mathsf{DER}_{\mathsf{init}}\) still needs to compute key \(K_i\) with \(m_{j^*}\) when its input satisfies \(\mathsf{sID} = s_{\mathsf{init}}\). Accordingly, we directly set \(m_j := m_j^*\).

**Game \(\mathbf{G}_{\mathbf{4}}^{b}\):** This game introduces two new random oracles \(\mathsf{F}_{\mathsf{R}}\) and \(\mathsf{F}_{\mathsf{I}}\), and modifies the keys produced by \(\mathsf{DER}_{\mathsf{resp}}\) and \(\mathsf{DER}_{\mathsf{init}}\). For \(\mathsf{DER}_{\mathsf{resp}}(\mathsf{sID}, M)\), if \(\mathsf{holder}[\mathsf{sID}] = j^*\) and decryption of \(c_j\) fails, \(K_r := \mathsf{F}_{\mathsf{R}}(m_i, c_j, K^*, i, j, M, M')\); for \(\mathsf{DER}_{\mathsf{init}}(\mathsf{sID}, M')\), if \(\mathsf{holder}[\mathsf{sID}] = j^*\) and decryption of \(c_i\) fails, \(K_i := \mathsf{F}_{\mathsf{I}}(c_i, m_j, \widetilde{c}, i, j, M, M')\).

It is easy to see that these two games are equivalent, if oracles \(\mathsf{H}_{\mathsf{resp}}\) and \(\mathsf{H}_{\mathsf{init}}\) are never queried with input \((s_{j^*}, \cdots)\) during the running of the adversary \(\mathcal{A}\). Since in both \(\mathbf{G}_{\mathbf{3}}^{b}\) and \(\mathbf{G}_{\mathbf{4}}^{b}\), \(s_{j^*}\) is uniformly sampled from \(\mathcal{M}\) and the running of \(\mathcal{A}\) no longer depends on \(s_{j^*}\), we have

\[
\left\lvert \Pr\left[1 \leftarrow \mathbf{G}_{\mathbf{3}}^{b}\right] - \Pr\left[1 \leftarrow \mathbf{G}_{\mathbf{4}}^{b}\right] \right\rvert \le \frac{q_{\mathsf{R}} + q_{\mathsf{I}}}{\lvert \mathcal{M} \rvert}. \tag{63}
\]

**Game \(\mathbf{G}_{\mathbf{5}}^{b}\):** This game is the same as \(\mathbf{G}_{\mathbf{4}}^{b}\), except that \(\mathsf{G}\) is set as \(\mathsf{G}_{\text{good}}\), a function with domain \(\mathcal{M}\) and codomin \(\mathcal{R}\), and \(\mathsf{G}_{\text{good}}(m)\) is uniformly sampled from \(\mathcal{R}_{\text{good}}(pk_{j^*}, sk_{j^*}, m)\) (Eq. (42)) for any \(m \in \mathcal{M}\). With the same analysis of the game hop \(\mathbf{G}_{\mathbf{7}}^{b}\) to \(\mathbf{G}_{\mathbf{8}}^{b}\) in the proof of Lemma 5, we have

\[
\left\lvert \Pr[1 \leftarrow \mathbf{G}_{\mathbf{4}}^{b}] - \Pr[1 \leftarrow \mathbf{G}_{\mathbf{5}}^{b}] \right\rvert \le q_{\mathsf{G}} \cdot \delta_{\mathrm{P}}. \tag{64}
\]

**Game \(\mathbf{G}_{\mathbf{6}}^{b}\):** Unlike game \(\mathbf{G}_{\mathbf{5}}^{b}\), this game modifies the definition of random oracle \(\mathsf{H}\) as follows.

\[
\begin{aligned}
&\mathsf{H}(m_1, m_2, K, i, j, M, M') \\
&= \begin{cases}
\mathsf{H}_1(\mathit{\Pi}_{\mathrm{PKE}}.\mathsf{Enc}(pk_{j^*}, m_1; \mathsf{G}(m_1)), m_2, K, i, j, M, M') & i = j^*, j \neq j^*, \\
\mathsf{H}_2(m_1, \mathit{\Pi}_{\mathrm{PKE}}.\mathsf{Enc}(pk_{j^*}, m_2; \mathsf{G}(m_2)), K, i, j, M, M') & i \neq j^*, j = j^*, \\
\mathsf{H}_3\left(\begin{array}{c} \mathit{\Pi}_{\mathrm{PKE}}.\mathsf{Enc}(pk_{j^*}, m_1; \mathsf{G}(m_1)), \\ \mathit{\Pi}_{\mathrm{PKE}}.\mathsf{Enc}(pk_{j^*}, m_2; \mathsf{G}(m_2)), K, i, j, M, M' \end{array}\right) & i = j^*, j = j^*, \\
\mathsf{H}_4(m_1, m_2, K, i, j, M, M') & \text{otherwise.}
\end{cases}
\end{aligned} \tag{65}
\]

<!-- PDF page 86 -->

In addition, \(\mathbf{G}_{\mathbf{6}}^{b}\) also modifies the definition of random oracles \(\mathsf{F}_{\mathsf{I}}\) and \(\mathsf{F}_{\mathsf{R}}\) as follows.

\[
\begin{aligned}
\mathsf{F}_{\mathsf{I}}(c, m, K, i, j, M, M') &= \begin{cases} \mathsf{F}_{\mathsf{I}}^{1}(c, \mathit{\Pi}_{\mathrm{PKE}}.\mathsf{Enc}(pk_{j^*}, m; \mathsf{G}(m)), K, i, j, M, M') & i = j = j^*, \\ \mathsf{F}_{\mathsf{I}}^{2}(c, m, K, i, j, M, M') & \text{otherwise,} \end{cases} \\
\mathsf{F}_{\mathsf{R}}(m, c, K, i, j, M, M') &= \begin{cases} \mathsf{F}_{\mathsf{R}}^{1}(\mathit{\Pi}_{\mathrm{PKE}}.\mathsf{Enc}(pk_{j^*}, m; \mathsf{G}(m)), c, K, i, j, M, M') & i = j = j^*, \\ \mathsf{F}_{\mathsf{R}}^{2}(m, c, K, i, j, M, M') & \text{otherwise.} \end{cases}
\end{aligned} \tag{66}
\]

In the above definitions, \(\mathsf{H}_1\), \(\mathsf{H}_2\), \(\mathsf{H}_3\), \(\mathsf{H}_4\), \(\mathsf{F}_{\mathsf{I}}^{1}\), \(\mathsf{F}_{\mathsf{I}}^{2}\), \(\mathsf{F}_{\mathsf{R}}^{1}\), and \(\mathsf{F}_{\mathsf{R}}^{2}\) are fresh random oracles cannot be directly accessed by the adversary \(\mathcal{A}\).

Notice that \(\mathsf{G}\) has been set as \(\mathsf{G}_{\text{good}}\) in games \(\mathbf{G}_{\mathbf{5}}^{b}\) and \(\mathbf{G}_{\mathbf{6}}^{b}\), where \(\mathsf{G}_{\text{good}}(m)\) is uniformly sampled from \(\mathcal{R}_{\text{good}}(pk_{j^*}, sk_{j^*}, m)\) for any \(m \in \mathcal{M}\). Hence, by the definition of \(\mathcal{R}_{\text{good}}(pk_{j^*}, sk_{j^*}, m)\) given in Eq. (42), we can conclude that the function \(g(\cdot) := \mathit{\Pi}_{\mathrm{PKE}}.\mathsf{Enc}(pk_{j^*}, \cdot; \mathsf{G}(\cdot))\) is an injective function. Thus, by the basic rules of random oracles, game \(\mathbf{G}_{\mathbf{6}}^{b}\) is only a conceptual change and

\[
\Pr\left[1 \leftarrow \mathbf{G}_{\mathbf{5}}^{b}\right] = \Pr\left[1 \leftarrow \mathbf{G}_{\mathbf{6}}^{b}\right]. \tag{67}
\]

**Game \(\mathbf{G}_{\mathbf{7}}^{b}\):** This game is the same as \(\mathbf{G}_{\mathbf{6}}^{b}\), except that it modifies the keys produced by \(\mathsf{DER}_{\mathsf{resp}}\) and \(\mathsf{DER}_{\mathsf{init}}\) as follows.

- For \(\mathsf{DER}_{\mathsf{resp}}(\mathsf{sID}, M)\), if \(j = j^*\), and \(i \neq j^*\) the key \(K_r\) is directly set to \(\mathsf{H}_2(m_i, c_j, K^*, i, j, M, M')\). Here \((j, i) = (\mathsf{holder}[\mathsf{sID}], \mathsf{peer}[\mathsf{sID}])\).
- For \(\mathsf{DER}_{\mathsf{resp}}(\mathsf{sID}, M)\), if \(j = j^*\), and \(i = j^*\) the key \(K_r\) is directly set to \(\mathsf{H}_3(c_i, c_j, K^*, i, j, M, M')\). Here \((j, i) = (\mathsf{holder}[\mathsf{sID}], \mathsf{peer}[\mathsf{sID}])\).
- For \(\mathsf{DER}_{\mathsf{init}}(\mathsf{sID}, M')\), if \(i = j^*\), and \(j \neq j^*\), the key \(K_i\) is directly set to \(\mathsf{H}_1(c_i, m_j, K', i, j, M, M')\). Here \((i, j) = (\mathsf{holder}[\mathsf{sID}], \mathsf{peer}[\mathsf{sID}])\).
- For \(\mathsf{DER}_{\mathsf{init}}(\mathsf{sID}, M')\), if \(i = j^*\), and \(j = j^*\), the key \(K_i\) is directly set to \(\mathsf{H}_3(c_i, c_j, K', i, j, M, M')\). Here \((i, j) = (\mathsf{holder}[\mathsf{sID}], \mathsf{peer}[\mathsf{sID}])\).

In this game, the secret key \(sk_{j^*}\) is no longer used to generated the final key \(K_r/K_i\).

In game \(\mathbf{G}_{\mathbf{6}}^{b}\), the final key produced by \(\mathsf{DER}_{\mathsf{resp}}\) for the input \((\mathsf{sID}, M)\) where \(M = (\widetilde{pk}, c_j)\), \((j, i) = (\mathsf{holder}[\mathsf{sID}], \mathsf{peer}[\mathsf{sID}])\) and \(j = j^*\) is

\[
K_r = \begin{cases}
\mathsf{F}_{\mathsf{R}}^{2}(m_i, c_j, K^*, i, j, M, M') & j = j^*, i \neq j^*, c_j \text{ decryption fails} & (\textbf{Branch 1}), \\
\mathsf{H}_2(m_i, c_j, K^*, i, j, M, M') & j = j^*, i \neq j^*, c_j \text{ decryption succeeds} & (\textbf{Branch 2}), \\
\mathsf{F}_{\mathsf{R}}^{1}(c_i, c_j, K^*, i, j, M, M') & j = j^*, i = j^*, c_j \text{ decryption fails} & (\textbf{Branch 3}), \\
\mathsf{H}_3(c_i, c_j, K^*, i, j, M, M') & j = j^*, i = j^*, c_j \text{ decryption succeeds} & (\textbf{Branch 4}).
\end{cases}
\]

Similarly, the final key produced by \(\mathsf{DER}_{\mathsf{init}}\) in game \(\mathbf{G}_{\mathbf{6}}^{b}\) for the input \((\mathsf{sID}, M')\) where \(M' = (c_i, c^*)\), \((i, j) = (\mathsf{holder}[\mathsf{sID}], \mathsf{peer}[\mathsf{sID}])\) and \(i = j^*\) is

\[
K_i = \begin{cases}
\mathsf{F}_{\mathsf{I}}^{2}(c_i, m_j, K', i, j, M, M') & i = j^*, j \neq j^*, c_i \text{ decryption fails} & (\textbf{Branch 5}), \\
\mathsf{H}_1(c_i, m_j, K', i, j, M, M') & i = j^*, j \neq j^*, c_i \text{ decryption succeeds} & (\textbf{Branch 6}), \\
\mathsf{F}_{\mathsf{I}}^{1}(c_i, c_j, K', i, j, M, M') & i = j^*, j = j^*, c_i \text{ decryption fails} & (\textbf{Branch 7}), \\
\mathsf{H}_3(c_i, c_j, K', i, j, M, M') & i = j^*, j = j^*, c_i \text{ decryption succeeds} & (\textbf{Branch 8}).
\end{cases}
\]

<!-- PDF page 87 -->

In the above equations, "\(c\) decryption fails" means \(\mathit{\Pi}_{\mathrm{PKE}}.\mathsf{Dec}(sk_{j^*}, c) = \bot\), or \(m := \mathit{\Pi}_{\mathrm{PKE}}.\mathsf{Dec}(sk_{j^*}, c) \neq \bot\) together with \(\mathit{\Pi}_{\mathrm{PKE}}.\mathsf{Enc}(pk_{j^*}, m; \mathsf{G}(m)) \neq c\). In contrast, "\(c\) decryption succeeds" means \(m := \mathit{\Pi}_{\mathrm{PKE}}.\mathsf{Dec}(sk_{j^*}, c) \neq \bot\) together with \(\mathit{\Pi}_{\mathrm{PKE}}.\mathsf{Enc}(pk_{j^*}, m; \mathsf{G}(m)) = c\).

We first focus on **Branch 1** and **2**, for which the inputs to \(\mathsf{F}_{\mathsf{R}}^{2}\) and \(\mathsf{H}_2\) are disjoint. Concretely, the input \(c_j\) to \(\mathsf{F}_{\mathsf{R}}^{2}\) always incurs decryption failure, while the input \(c_j\) to \(\mathsf{H}_2\) always decrypts correctly. Note that the adversary \(\mathcal{A}\) can only obtain outputs of \(\mathsf{H}_2\) by querying \(\mathsf{H}\) or CORRUPT, but by the definition of \(\mathsf{H}\) given in Eq. (65), and the fact that \(\mathsf{G}\) is replaced by \(\mathsf{G}_{\text{good}}\), \(\mathcal{A}\) can never obtain \(\mathsf{H}_2(m, c, \cdots)\) where \(c\) incurs decryption failure. Furthermore, by the definition of \(\mathsf{DER}_{\mathsf{resp}}\), \(\mathsf{F}_{\mathsf{R}}^{2}\) is only used to generate a key when \(c_j\) fails decryption. Therefore, even if \(\mathcal{A}\) is allowed to query CORRUPT, it can never obtain \(\mathsf{F}_{\mathsf{R}}^{2}(m, c, \cdots)\) where \(c\) decrypts correctly. It follows that the input domain of \(\mathsf{F}_{\mathsf{R}}^{2}\) and \(\mathsf{H}_2\) are disjoint in game \(\mathbf{G}_{\mathbf{6}}^{b}\). We can hence equivalently merge **Branch 1** and **2**: whenever \(j = j^*\) and \(i \neq j^*\), we directly set \(K_r = \mathsf{H}_2(m_i, c_j, K^*, i, j, M, M')\), removing the step that uses the secret key \(sk_{j^*}\) to verify whether \(c_j\) decrypts correctly. The analysis for **Branch 5** and **6** is analogous to that for **Branch 1** and **2**, and these two branches can also be merged with responses returned from \(\mathsf{H}_1\), again without relying on \(sk_{j^*}\).

We now turn to **Branch 3**, **4**, **7**, and **8**. First, the ciphertext \(c_i\) in **Branch 4** always decrypts correctly, since inside \(\mathsf{DER}_{\mathsf{resp}}\), \(c_i = \mathit{\Pi}_{\mathrm{PKE}}.\mathsf{Enc}(pk_{j^*}, m_i, \mathsf{G}(m_i))\) and the \(\mathsf{G}\) is replaced by \(\mathsf{G}_{\text{good}}\). Similarly, \(c_j\) in **Branch 8** is guaranteed to decrypt correctly, as the \(c_j\) used by \(\mathsf{DER}_{\mathsf{init}}\) is generated by INIT, where \(c_j = \mathit{\Pi}_{\mathrm{PKE}}.\mathsf{Enc}(pk_{j^*}, m_j, \mathsf{G}(m_j))\) and the \(\mathsf{G}\) is replaced by \(\mathsf{G}_{\text{good}}\). Observe that for the two ciphertexts \(c_i\) and \(c_j\) involved in **Branch 3** and **7**, at least one of them results in decryption failure. Consequently, the random oracle inputs for these two branches are disjoint from those of **Branch 4** and **8**. As for \(\mathsf{H}_3\), although \(\mathcal{A}\) can obtain outputs of \(\mathsf{H}_3\) by querying \(\mathsf{H}\) or CORRUPT, by the definition of \(\mathsf{H}\) given in Eq. (65), and the fact that \(\mathsf{G}\) is replaced by \(\mathsf{G}_{\text{good}}\), \(\mathcal{A}\) can never obtain \(\mathsf{H}_{\mathsf{3}}(c, c', \cdots)\) where either \(c\) or \(c'\) fails decryption. Regarding \(\mathsf{F}_{\mathsf{R}}^{1}\) and \(\mathsf{F}_{\mathsf{I}}^{1}\), \(\mathcal{A}\) can only learn their outputs indirectly by querying CORRUPT. From Eq. (66) and the definitions of \(\mathsf{DER}_{\mathsf{resp}}\) and \(\mathsf{DER}_{\mathsf{init}}\), any \(\mathsf{F}_{\mathsf{R}}^{1}(c, c', \cdots)\) obtained by \(\mathcal{A}\) must satisfy that \(c\) decrypts correctly while \(c'\) incurs decryption failure; in contrast, any \(\mathsf{F}_{\mathsf{I}}^{1}(c, c', \cdots)\) obtained by \(\mathcal{A}\) must satisfy that \(c\) incurs decryption failure while \(c'\) decrypts correctly. This implies that the input domains of \(\mathsf{H}_3\) \(\mathsf{F}_{\mathsf{R}}^{1}\) and \(\mathsf{F}_{\mathsf{I}}^{1}\) are pairwise disjoint in game \(\mathbf{G}_{\mathbf{6}}^{b}\). We can hence equivalently merge **Branch 3**, **4**, **7**, and **8**: we directly use \(\mathsf{H}_{\mathsf{3}}\) to generate \(K_r\) or \(K_i\) when \(i = j = j^*\), removing the step that uses \(sk_{j^*}\) to verify whether \(c_i\) and \(c_j\) decrypts correctly. Combining the above analysis for **Branch 1** to **8**, \(K_r\) and \(K_i\) can be equivalently generated as follows:

\[
\begin{aligned}
K_r &= \begin{cases} \mathsf{H}_2(m_i, c_j, K^*, i, j, M, M') & j = j^*, i \neq j^*, \\ \mathsf{H}_3(c_i, c_j, K^*, i, j, M, M') & j = j^*, i = j^*, \end{cases} \\
K_i &= \begin{cases} \mathsf{H}_1(c_i, m_j, K', i, j, M, M') & i = j^*, j \neq j^*, \\ \mathsf{H}_3(c_i, c_j, K', i, j, M, M') & i = j^*, j = j^*. \end{cases}
\end{aligned}
\]

This exactly matches the construction of game \(\mathbf{G}_{\mathbf{7}}^{b}\), leading to

\[
\Pr\left[1 \leftarrow \mathbf{G}_{\mathbf{6}}^{b}\right] = \Pr\left[1 \leftarrow \mathbf{G}_{\mathbf{7}}^{b}\right]. \tag{68}
\]

<!-- PDF page 88 -->

**Game \(\mathbf{G}_{\mathbf{8}}^{b}\):** In this game, we switch back to using \(\mathsf{G} \xleftarrow{\$} \mathrm{Fcs}[\mathcal{M}, \mathcal{R}]\) instead of \(\mathsf{G}_{\text{good}}\). With the same analysis of the game hop \(\mathbf{G}_{\mathbf{7}}^{b}\) to \(\mathbf{G}_{\mathbf{8}}^{b}\) in the proof of Lemma 5,

\[
\left\lvert \Pr[1 \leftarrow \mathbf{G}_{\mathbf{7}}^{b}] - \Pr[1 \leftarrow \mathbf{G}_{\mathbf{8}}^{b}] \right\rvert \le q_{\mathsf{G}} \cdot \delta_{\mathrm{P}}. \tag{69}
\]

**Game \(\mathbf{G}_{\mathbf{9}}^{b}\):** This game is the same as \(\mathbf{G}_{\mathbf{8}}^{b}\), except that it modifies the keys produced by \(\mathsf{DER}_{\mathsf{init}}\) and \(\mathsf{DER}_{\mathsf{resp}}\):

- For \(\mathsf{DER}_{\mathsf{init}}\) with input \((\mathsf{sID} \neq s_{\mathsf{init}}, M')\), if the ephemeral public key \(\widetilde{pk}\) parsed from \(\mathsf{st}[\mathsf{sID}]\) equals \(\widetilde{pk}^*\), it directly sets \(K_i\) to a uniformly random value of \(\mathcal{K}\).
- For \(\mathsf{DER}_{\mathsf{init}}\) with input \((s_{\mathsf{init}}, M')\), if there exists a \(\mathsf{sID} \neq s_{\mathsf{init}}\) such that \(\mathsf{sID}\) and \(s_{\mathsf{init}}\) become matching after performing the assignment \(\mathsf{rece}(s_{\mathsf{init}}) := M'\), it directly sets \(K_i\) to a uniformly random value of \(\mathcal{K}\).
- For \(\mathsf{DER}_{\mathsf{resp}}\) with input \((\mathsf{sID}, M)\), if \(\mathsf{sID}\) and \(s_{\mathsf{init}}\) become matching after performing the assignment \((\mathsf{sent}(\mathsf{sID}), \mathsf{rece}(\mathsf{sID})) := (M', M)\), it sets \(K_r\) to a uniformly random value of \(\mathcal{K}\).

These modifications are introduced to guarantee those sessions distinct from \(s_{\mathsf{init}}\) never query the random oracle with the same \((M, M')\) used by \(s_{\mathsf{init}}\) for generating the final key; this property will be used in our subsequent game transitions.

Notice that outputting 1 in game \(\mathbf{G}_{\mathbf{8}}^{b}\) ensures \(\mathfrak{M}(\mathsf{sID}^*) = \varnothing\), \(\mathsf{role}[\mathsf{sID}^*] = \mathsf{initiator}\), and \(\mathsf{sID}^* = s_{\mathsf{init}}\). Hence, on the event that the game outputs 1, the adversary \(\mathcal{A}\) cannot detect the latter two modifications made in game \(\mathbf{G}_{\mathbf{9}}^{b}\). Regarding the first modification, since \(\mathsf{st}[\mathsf{sID}]\) is honestly generated by \(\mathsf{INIT}(\mathsf{sID})\), the probability that it also produce \(\widetilde{pk}^*\) is at most \(\gamma(\mathit{\Pi}_{\mathrm{KEM}}.\mathsf{KeyGen})\), and hence we have

\[
\left\lvert \Pr[1 \leftarrow \mathbf{G}_{\mathbf{8}}^{b}] - \Pr[1 \leftarrow \mathbf{G}_{\mathbf{9}}^{b}] \right\rvert \le S \cdot \gamma(\mathit{\Pi}_{\mathrm{KEM}}.\mathsf{KeyGen}). \tag{70}
\]

**Game \(\mathbf{G}_{\mathbf{10}}^{b}\):** This game is the same as \(\mathbf{G}_{\mathbf{9}}^{b}\), except that in \(\mathsf{DER}_{\mathsf{init}}(s_{\mathsf{init}}, M')\) it no longer performs \(m_j := m_{j^*}\) and directly sets \(K_i := k^*\). Here \(k^*\) is a fresh uniformly random value in \(\mathcal{K}\) sampled at the game begining. Note that in this game, the plaintext \(m_{j^*}\) is no longer used by \(\mathsf{DER}_{\mathsf{init}}(s_{\mathsf{init}}, M')\) to generated the final key \(K_i\).

Let \((i, j) := (\mathsf{holder}[\mathsf{sID}], \mathsf{peer}[\mathsf{sID}])\). Define \(\mathsf{Error}\) as the event such that, just after the query \(\mathsf{DER}_{\mathsf{init}}(s_{\mathsf{init}}, M')\) finishes the assignment \((\mathsf{sent}(s_{\mathsf{init}}), \mathsf{rece}(s_{\mathsf{init}})) := (\widetilde{M}, M')\), there exists a session \(\mathsf{sID} \neq s_{\mathsf{init}}\) for which \(\mathsf{sID}\) and \(s_{\mathsf{init}}\) constitute a matching session pair. Now, according to the definition of game \(\mathbf{G}_{\mathbf{9}}^{b}\), the final key \(K_i\) generated by \(\mathsf{DER}_{\mathsf{init}}(s_{\mathsf{init}}, M' = (c_i, \widetilde{c}))\) in this game is:

\[
K_i = \begin{cases} k \xleftarrow{\$} \mathcal{K} & \mathsf{Error} \text{ occurs,} \\ k' & \mathsf{Error} \text{ does not occur,} \end{cases}
\]

<!-- PDF page 89 -->

where

\[
k' := \begin{cases}
\mathsf{H}_{\mathsf{init}}(s_i, c_i, m_{j^*}, K', i, j, M, M') & i \neq j^*, j = j^*, c_i \text{ decryption fails,} \\
\mathsf{H}_2(m_i', c_j^*, K', i, j, M, M') & i \neq j^*, j = j^*, c_i \text{ decryption succeeds,} \\
\mathsf{H}_3(c_i, c_j^*, K', i, j, M, M') & i = j^*, j = j^*, \\
\mathsf{H}_{\mathsf{init}}(s_i, c_i, m_{j^*}, K', i, j, M, M') & i \neq j^*, j \neq j^*, c_i \text{ decryption fails,} \\
\mathsf{H}_4(m_i', m_{j^*}, K', i, j, M, M') & i \neq j^*, j \neq j^*, c_i \text{ decryption succeeds,} \\
\mathsf{H}_1(c_i, m_{j^*}, K', i, j, M, M') & i = j^*, j \neq j^*.
\end{cases} \tag{71}
\]

In game \(\mathbf{G}_{\mathbf{9}}^{b}\), \(\neg\mathsf{Error}\) implies that just after executing \(\mathsf{DER}_{\mathsf{init}}(s_{\mathsf{init}}, M')\), \(s_{\mathsf{init}}\) does not form a matching session with any session established prior to this execution. Consequently, for all random oracle queries submitted by \(\mathsf{DER}_{\mathsf{resp}}\) to derivate key before this execution, the value \((M, M')\) contained in these queries must differ from the \((\widetilde{M}, M')\) used by \(s_{\mathsf{init}}\). We recall that first and third modifications introduced in \(\mathbf{G}_{\mathbf{9}}^{b}\) further guarantee that the \((M, M')\) appearing in key-derivation random oracle queries issued by \(\mathsf{DER}_{\mathsf{init}}\) and subsequent \(\mathsf{DER}_{\mathsf{resp}}\) is distinct from the \((\widetilde{M}, M')\) used by \(s_{\mathsf{init}}\). Therefore, conditioned on \(\neg\mathsf{Error}\), the adversary \(\mathcal{A}\) cannot obtain \(k'\) via the strategy of first querying \(\mathsf{DER}_{\mathsf{init}}\) or \(\mathsf{DER}_{\mathsf{resp}}\) and then querying \(\mathsf{REVEAL}\). Instead, \(\mathcal{A}\) can only obtain \(k'\) either by querying \(\mathsf{H}_{\mathsf{init}}\) with input \((*, *, m_{j^*}, \cdots)\), or by querying \(\mathsf{H}\) with input \((*, m, \cdots)\) where \(m = m_{j^*}\) or \(m \neq m_{j^*} \land \mathit{\Pi}_{\mathrm{PKE}}.\mathsf{Enc}(pk_{j^*}, m; \mathsf{G}(m)) = c_{j^*}\). Define events

\[
\mathsf{Bad}_{\mathsf{G}, m_j^*}^{b} \ (b \in \{0, 1\}): \text{During the running of } \mathcal{A}, \text{ either } \mathsf{H}_{\mathsf{init}} \text{ is ever queried with input } (*, *, m_{j^*}, \cdots) \text{ or } \mathsf{H} \text{ is ever queried with input } (*, m, \cdots) \text{ where } m \in S_{\mathsf{G}, m_j^*} \text{ and } S_{\mathsf{G}, m_j^*} := \{m_j^*\} \cup \{m : m \neq m_{j^*} \land \mathit{\Pi}_{\mathrm{PKE}}.\mathsf{Enc}(pk_{j^*}, m, \mathsf{G}(m)) = c_{j^*}\}.
\]

Here \(b\) denotes whether the oracle \(\mathsf{TEST}\) returns \(K_0^*\) or \(K_1^*\). In fact, the above analysis implies that, conditioned on \(\neg\mathsf{Error} \land \neg\mathsf{Bad}_{\mathsf{G}, m_j^*}^{b}\), \(\mathcal{A}\)'s view in game \(\mathbf{G}_{\mathbf{9}}^{b}\) is independent of the random oracle values in all branches corresponding to \(k'\) (Eq. (71)). Consequently, these values are uniformly random in \(\mathcal{A}\)'s view, and thus \(k'\) can be equivalently repalced by

\[
k' = \begin{cases}
k_1 \xleftarrow{\$} \mathcal{K} & i \neq j^*, j = j^*, c_i \text{ decryption fails,} \\
k_2 \xleftarrow{\$} \mathcal{K} & i \neq j^*, j = j^*, c_i \text{ decryption succeeds,} \\
k_3 \xleftarrow{\$} \mathcal{K} & i = j^*, j = j^*, \\
k_4 \xleftarrow{\$} \mathcal{K} & i \neq j^*, j \neq j^*, c_i \text{ decryption fails,} \\
k_5 \xleftarrow{\$} \mathcal{K} & i \neq j^*, j \neq j^*, c_i \text{ decryption succeeds,} \\
k_6 \xleftarrow{\$} \mathcal{K} & i = j^*, j \neq j^*.
\end{cases}
\]

At this point, the operation "\(m_j := m_{j^*}\)" can be directly omitted since the generation of \(k'\) no longer uses it. Note that \(k'\) given in the above equation is obviously still a uniformly random vale of \(\mathcal{K}\). Thus, we have equivalently transitioned to the setting of game \(\mathbf{G}_{\mathbf{10}}^{b}\), which indicates that

\[
\begin{align}
\Pr\left[1 \leftarrow \mathbf{G}_{\mathbf{9}}^{b} \land \neg\mathsf{Error} \land \neg\mathsf{Bad}_{\mathsf{G}, m_j^*}^{b}\right] &= \Pr\left[1 \leftarrow \mathbf{G}_{\mathbf{10}}^{b} \land \neg\mathsf{Error} \land \neg\mathsf{Bad}_{\mathsf{G}, m_j^*}^{b}\right], \tag{72} \\
\Pr\left[\neg\mathsf{Error} \land \neg\mathsf{Bad}_{\mathsf{G}, m_j^*}^{b} : \mathbf{G}_{\mathbf{9}}^{b}\right] &= \Pr\left[\neg\mathsf{Error} \land \neg\mathsf{Bad}_{\mathsf{G}, m_j^*}^{b} : \mathbf{G}_{\mathbf{10}}^{b}\right]. \tag{73}
\end{align}
\]

<!-- PDF page 90 -->

Since the event \(\mathsf{Error}\) depends only on the game execution prior to the query \(\mathsf{DER}_{\mathsf{init}}(s_{\mathsf{init}}, M')\), and games \(\mathbf{G}_{\mathbf{9}}^{b}\) and \(\mathbf{G}_{\mathbf{10}}^{b}\) are identical up to that point, we have \(\Pr[\neg\mathsf{Error} : \mathbf{G}_{\mathbf{9}}^{b}] = \Pr[\neg\mathsf{Error} : \mathbf{G}_{\mathbf{10}}^{b}]\). Combining this equation with Eq. (73),

\[
\Pr\left[\neg\mathsf{Error} \land \mathsf{Bad}_{\mathsf{G}, m_j^*}^{b} : \mathbf{G}_{\mathbf{9}}^{b}\right] = \Pr\left[\neg\mathsf{Error} \land \mathsf{Bad}_{\mathsf{G}, m_j^*}^{b} : \mathbf{G}_{\mathbf{10}}^{b}\right]. \tag{74}
\]

Now we can compute

\[
\begin{aligned}
&\left\lvert \Pr\left[1 \leftarrow \mathbf{G}_{\mathbf{9}}^{b}\right] - \Pr\left[1 \leftarrow \mathbf{G}_{\mathbf{10}}^{b}\right] \right\rvert \\
&\overset{(a)}{=} \left\lvert \Pr\left[1 \leftarrow \mathbf{G}_{\mathbf{9}}^{b} \land \neg\mathsf{Error}\right] - \Pr\left[1 \leftarrow \mathbf{G}_{\mathbf{10}}^{b} \land \neg\mathsf{Error}\right] \right\rvert \\
&\overset{(b)}{=} \left\lvert \Pr\left[1 \leftarrow \mathbf{G}_{\mathbf{9}}^{b} \land \neg\mathsf{Error} \land \mathsf{Bad}_{\mathsf{G}, m_j^*}^{b}\right] - \Pr\left[1 \leftarrow \mathbf{G}_{\mathbf{10}}^{b} \land \neg\mathsf{Error} \land \mathsf{Bad}_{\mathsf{G}, m_j^*}^{b}\right] \right\rvert \tag{75} \\
&\overset{(c)}{\le} \Pr\left[\neg\mathsf{Error} \land \mathsf{Bad}_{\mathsf{G}, m_j^*}^{b} : \mathbf{G}_{\mathbf{10}}^{b}\right] \\
&\le \Pr\left[\mathsf{Bad}_{\mathsf{G}, m_j^*}^{b} : \mathbf{G}_{\mathbf{10}}^{b}\right].
\end{aligned}
\]

Here, \((a)\) holds because the event that the game outputs 1 guarantees \(\mathfrak{M}(\mathsf{sID}^*) = \varnothing\) and \(\mathsf{sID}^* = s_{\mathsf{init}}\), which implies the event \(\mathsf{Error}\) does not occur. \((b)\) follows from Eq. (72) and \((c)\) follows from Eq. (74). Next, to compute \(\Pr[\mathsf{Bad}_{\mathsf{G}, m_j^*}^{b} : \mathbf{G}_{\mathbf{10}}^{b}]\), we first define two new events as:

\[
\begin{aligned}
&\mathsf{Bad}_{m_j^*}^{b} \ (b \in \{0, 1\}): \text{This event is the same as } \mathsf{Bad}_{\mathsf{G}, m_j^*}^{b}, \text{ except that the set} \\
&S_{\mathsf{G}, m_j^*} := \{m_j^*\} \cup \{m : m \neq m_{j^*} \land \mathit{\Pi}_{\mathrm{PKE}}.\mathsf{Enc}(pk_{j^*}, m; \mathsf{G}(m)) = c_{j^*}\} \text{ is replaced by} \\
&S_{m_j^*} := \{m_j^*\}. \\
&\mathsf{Coll}_{m_j^*} : \text{There exists a } m \neq m_{j^*} \text{ such that } \mathit{\Pi}_{\mathrm{PKE}}.\mathsf{Enc}(pk_{j^*}, m; \mathsf{G}(m)) = c_{j^*}.
\end{aligned}
\]

Obviously, if \(\mathsf{Coll}_{m_j^*}\) does not occur, \(\{m : m \neq m_{j^*} \land \mathit{\Pi}_{\mathrm{PKE}}.\mathsf{Enc}(pk_{j^*}, m; \mathsf{G}(m)) = c_{j^*}\}\) is an empty set and thus \(S_{\mathsf{G}, m_j^*}\) and \(S_{m_j^*}\) are identical. Therefore, we have

\[
\left\lvert \Pr\left[\mathsf{Bad}_{\mathsf{G}, m_j^*}^{b} : \mathbf{G}_{\mathbf{10}}^{b}\right] - \Pr\left[\mathsf{Bad}_{m_j^*}^{b} : \mathbf{G}_{\mathbf{10}}^{b}\right] \right\rvert \le \Pr\left[\mathsf{Coll}_{m_j^*} : \mathbf{G}_{\mathbf{10}}^{b}\right] \overset{(a)}{\le} 2 \cdot \delta_{\mathrm{P}}. \tag{76}
\]

Here \((a)\) uses the following corollary.

**Corollary 1.** For a \(\delta\)-correct PKE scheme \(\mathit{\Pi}_{\mathrm{PKE}}\) with message space \(\mathcal{M}\) and randomness space \(\mathcal{R}\), we have

\[
\Pr\left[\exists m \neq m^*, \mathit{\Pi}_{\mathrm{PKE}}.\mathsf{Enc}(pk, m; \mathsf{G}(m)) = \mathit{\Pi}_{\mathrm{PKE}}.\mathsf{Enc}(pk, m^*; \mathsf{G}(m^*))\right] \le 2 \cdot \delta,
\]

where the probability is taken over \((pk, sk) \leftarrow \mathit{\Pi}_{\mathrm{PKE}}.\mathsf{KeyGen}\), \(m^* \xleftarrow{\$} \mathcal{M}\) and \(\mathsf{G} \xleftarrow{\$} \mathrm{Fcs}[\mathcal{M}, \mathcal{R}]\).

**Game \(\mathbf{G}_{\mathbf{11}}^{b}\):** This game is the same as \(\mathbf{G}_{\mathbf{10}}^{b}\), except that in \(\mathsf{Challenge}(s_{\mathsf{init}}, j^*)\) it replaces \(\mathsf{G}(m_{j^*})\) by \(r^*\), a fresh uniformly random value in \(\mathcal{R}\).

<!-- PDF page 91 -->

Denote \(\mathsf{BadG}^b_{m^*_j}\) as the event that during the running of \(\mathcal{A}\), \(\mathsf{G}\) is ever queried with input \(m_{j^*}\). Then, by the basic rules of random oracles, we have

\[
\begin{aligned}
\left\lvert \Pr\left[1 \leftarrow \mathbf{G^b_{10}}\right] - \Pr\left[1 \leftarrow \mathbf{G^b_{11}}\right] \right\rvert &\le \Pr\left[\mathsf{BadG}^b_{m^*_j} : \mathbf{G^b_{11}}\right], \\
\left\lvert \Pr\left[\mathsf{Bad}^b_{m^*_j} : \mathbf{G^b_{10}}\right] - \Pr\left[\mathsf{Bad}^b_{m^*_j} : \mathbf{G^b_{11}}\right] \right\rvert &\le \Pr\left[\mathsf{BadG}^b_{m^*_j} : \mathbf{G^b_{11}}\right].
\end{aligned}
\tag{77}
\]

As for the probability \(\Pr[\mathsf{BadG}^b_{m_{j^*}} : \mathbf{G^b_{11}}]\), we first construt a OW-CPA adversary \(\mathcal{B}_b\) (\(b \in \{0,1\}\)) against \(\Pi_{\mathrm{PKE}}\) as follows, and then bound this probability by using \(\mathcal{B}_b\)'s advantage.

- The input of \(\mathcal{B}_b\) is \((pk_{j^*}, c_{j^*})\), where \(pk_{j^*}\) is the public key and \(c_{j^*}\) is the challenge ciphertext.
- \(\mathcal{B}_b\) runs game \(\mathbf{G^b_{11}}\), simulates the random oracles on-th-fly.
- When running \(\mathsf{Challenge}(s_{\mathsf{init}}, j^*)\), \(\mathcal{B}_b\) replaces the \((pk_{j^*}, c_{j^*})\) generated there by its own input.
- After \(\mathcal{A}\) returns its output \(b'\), \(\mathcal{B}_b\) uniformly samples an element from the record lists of the random oracle \(\mathsf{G}\), which we denote as \(m\), and then returns \(m\) as its final output.

We stress that although \(\mathcal{B}_b\) dose not have the secret key \(sk_{j^*}\) corresponding to \(pk_{j^*}\) and the plaintext \(m_{j^*}\), it can still run game \(\mathbf{G^b_{11}}\) normally, as the computations of this game no longer require \(sk_{j^*}\) and \(m_{j^*}\). Obviously, for any \(b \in \{0,1\}\), the running time of \(\mathcal{B}_b\) is roughly the same as those of \(\mathcal{A}\), and \(\mathsf{BadG}^b_{m_{j^*}}\) occurring implies that \(\mathcal{B}_b\) has an advantage at least \(1/(q_{\mathsf{H}} + q_{\mathsf{G}})\) to successfully guess the plaintext \(m_{j^*}\) of \(c_{j^*}\). Thus, we have

\[
\Pr\left[\mathsf{BadG}^b_{m_{j^*}} : \mathbf{G^b_{11}}\right] \le (q_{\mathsf{H}} + q_{\mathsf{G}}) \cdot \mathrm{Adv}^{\text{OW-CPA}}_{\Pi_{\mathrm{PKE}}}(\mathcal{B}_b).
\tag{78}
\]

The probability \(\Pr[\mathsf{Bad}^b_{m^*_j} : \mathbf{G^b_{11}}]\) can be similarly upper bounded, that is, there exists a OW-CPA adversary \(\mathcal{B}'_b\) (\(b \in \{0,1\}\)) (with roughly the same running time of \(\mathcal{A}\)) against \(\Pi_{\mathrm{PKE}}\) such that

\[
\Pr\left[\mathsf{Bad}^b_{m_{j^*}} : \mathbf{G^b_{11}}\right] \le (q_{\mathsf{I}} + q_{\mathsf{H}}) \cdot \mathrm{Adv}^{\text{OW-CPA}}_{\Pi_{\mathrm{PKE}}}(\mathcal{B}'_b).
\tag{79}
\]

**Game \(\mathbf{G^b_{12}}\):** This game is the same as \(\mathbf{G^b_{11}}\), except that the oracle \(\mathsf{TEST}\) directly sets \(K_0^*\) as \(k^*\), rather than \(\mathsf{sKey}[\mathsf{sID}^*]\). Since outputting 1 in game \(\mathbf{G^b_{11}}\) guarantees \(\mathfrak{M}(\mathsf{sID}^*) = \emptyset\), \(\mathsf{role}[\mathsf{sID}^*] = \mathsf{initiator}\), \(\mathsf{sID}^* = s_{\mathsf{init}}\), \(\mathsf{peer}(\mathsf{sID}^*) = j^*\), and \(\mathsf{sID}^*\) is fresh, the \(K_0^*\) in game \(\mathbf{G^b_{11}}\) is also \(k^*\) if it finally outputs 1. Thus, game \(\mathbf{G^b_{12}}\) is only a conceptual change and

\[
\Pr\left[1 \leftarrow \mathbf{G^b_{11}}\right] = \Pr\left[1 \leftarrow \mathbf{G^b_{12}}\right].
\tag{80}
\]

**Game \(\mathbf{G^b_{13}}\):** This game is the same as \(\mathbf{G^b_{12}}\), except that in \(\mathsf{DER}_{\mathsf{init}}(s_{\mathsf{init}}, M')\) it direclty sets \(K_i := 0\). Similar to the above game hop, since outputting 1 in game \(\mathbf{G^b_{12}}\) guarantees \(\mathfrak{M}(\mathsf{sID}^*) = \emptyset\), \(\mathsf{role}[\mathsf{sID}^*] = \mathsf{initiator}\), \(\mathsf{sID}^* = s_{\mathsf{init}}\), \(\mathsf{peer}(\mathsf{sID}^*) = j^*\), and \(\mathsf{sID}^*\) is fresh, the adversary \(\mathcal{A}\) never queries \(\mathsf{REVEAL}\) with \(s_{\mathsf{init}}\) to get the \(K_i\)

<!-- PDF page 92 -->

if the game finally outputs 1, and thus \(\mathcal{A}\) cannot detect our change in game \(\mathbf{G^b_{13}}\). Therefore, we have

\[
\Pr\left[1 \leftarrow \mathbf{G^b_{12}}\right] = \Pr\left[1 \leftarrow \mathbf{G^b_{13}}\right].
\tag{81}
\]

In game \(\mathbf{G^b_{13}}\), \(K_0^*\) and \(K_1^*\) are both uniformly random values in \(\mathcal{K}\), and thus

\[
\Pr\left[1 \leftarrow \mathbf{G^0_{13}}\right] = \Pr\left[1 \leftarrow \mathbf{G^1_{13}}\right].
\tag{82}
\]

At this point, by combining Eq. (59) to Eq. (64), Eq. (67) to Eq. (70), Eq. (75) to Eq. (82), and folding adversaries \(\mathcal{B}_0\), \(\mathcal{B}_1\), \(\mathcal{B}'_0\), \(\mathcal{B}'_1\) into one adversary \(\mathcal{B}\), we obtain

\[
\begin{aligned}
\textbf{Case 3} \le{}& 2S^2N \cdot \gamma(\Pi_{\mathrm{KEM}}.\mathsf{KeyGen}) + \frac{2SN(q_{\mathsf{R}} + q_{\mathsf{I}})}{\lvert\mathcal{M}\rvert} \\
& + 4SN(q_{\mathsf{G}} + 1) \cdot \delta_{\mathrm{P}} + 8SN(q_{\mathsf{G}} + 2q_{\mathsf{H}} + q_{\mathsf{I}}) \cdot \mathrm{Adv}^{\text{OW-CPA}}_{\Pi_{\mathrm{PKE}}}(\mathcal{B}).
\end{aligned}
\]

This completes the proof of Lemma 6. \(\square\)

<!-- PDF page 93 -->

### A.4 Proof of Lemma 7

*Proof.* To prove this lemma, we introduce a sequence of games \(\mathbf{G}^b_{\mathbf{0}}\) to \(\mathbf{G}^b_{\mathbf{8}}\) (\(b \in \{0,1\}\)) as shown in Fig. 14. In these games, \(\mathsf{H}_{\mathsf{init}}\), \(\mathsf{H}_{\mathsf{resp}}\), \(\mathsf{G}\), and \(\mathsf{H}\) are random oraces, and the adversary \(\mathcal{A}\) can also query a set of oracles \(\mathcal{O}_{\mathrm{AKE}} = \{\mathsf{EST}, \mathsf{INIT}, \mathsf{DER}_{\mathsf{resp}}, \mathsf{DER}_{\mathsf{init}}, \mathsf{REVEAL}, \mathsf{REV}\text{-}\mathsf{STATE}, \mathsf{CORRUPT}, \mathsf{TEST}\}\).

**Game \(\mathbf{G}^b_{\mathbf{0}}\):** This game is the same as \(\mathsf{KeyIND}^{\mathcal{A},b}_{\Pi_{\mathrm{AKE}}}\) (Fig. 4), except that it additionally checks whether \(\mathfrak{M}(\mathsf{sID}^*) = \emptyset \wedge \mathsf{role}[\mathsf{sID}^*] = \mathsf{responder}\) occurs, and directly returns 0 if this check fails. Thus,

\[
\Pr\left[1 \leftarrow \mathbf{G}^b_{\mathbf{0}}\right] = \Pr\left[1 \leftarrow \mathsf{KeyIND}^{\mathcal{A},b}_{\Pi_{\mathrm{AKE}}} \wedge \mathfrak{M}(\mathsf{sID}^*) = \emptyset \wedge \mathsf{role}[\mathsf{sID}^*] = \mathsf{responder}\right].
\tag{83}
\]

**Game \(\mathbf{G}^b_{\mathbf{1}}\):** This game is the same as \(\mathbf{G}^b_{\mathbf{1}}\), except that at the very beginning, it uniformly samples a session \(s_{\mathsf{resp}}\) from \(\{1, \ldots, S\}\) and an index \(i^*\) form \(\{1, \ldots, N\}\), and checks whether \(\mathsf{sID}^* = s_{\mathsf{resp}}\) and \(\mathsf{peer}(\mathsf{sID}^*) = i^*\) at the end. If such check fails, game \(\mathbf{G}^b_{\mathbf{1}}\) directly returns 0.

In game \(\mathbf{G}^b_{\mathbf{1}}\), we make a random guess at the beginning, hoping to directly obtain \(\mathsf{sID}^*\) and \(\mathsf{peer}(\mathsf{sID}^*)\) (i.e., the \(s_{\mathsf{resp}}\) and \(i^*\)). This guessing step is necessary; with it, we can embed the challenge ciphertext of \(\Pi_{\mathrm{PKE}}\) into the computation of \(\mathsf{DER}_{\mathsf{resp}}(s_{\mathsf{resp}})\). As for the difference between games \(\mathbf{G}^b_{\mathbf{0}}\) and \(\mathbf{G}^b_{\mathbf{1}}\), we have

\[
\Pr\left[1 \leftarrow \mathbf{G}^b_{\mathbf{0}}\right] = SN \cdot \Pr\left[1 \leftarrow \mathbf{G}^b_{\mathbf{1}}\right].
\tag{84}
\]

**Game \(\mathbf{G}^b_{\mathbf{2}}\):** This game is the same as \(\mathbf{G}^b_{\mathbf{1}}\), except that it introduces a new procedure \(\mathsf{Challenge}(s_{\mathsf{resp}}, i^*)\) and modifies the computations of \(\mathsf{DER}_{\mathsf{resp}}\) according to the internal random values generated by \(\mathsf{Challenge}(s_{\mathsf{resp}}, i^*)\), as detailed below:

- \(\mathsf{Challenge}(s_{\mathsf{resp}}, i^*)\) honestly simulates the generation of \(c_i\) in \(\mathsf{DER}_{\mathsf{resp}}(s_{\mathsf{resp}})\). Specifically, this procedure samples \(m_{i^*} \xleftarrow{\$} \mathcal{M}\) and then computes \(c_{i^*} := \Pi_{\mathrm{PKE}}.\mathsf{Enc}(pk_{i^*}, m_{i^*}; \mathsf{G}(m_{i^*}))\).
- For \(\mathsf{DER}_{\mathsf{resp}}\), if the input session is \(s_{\mathsf{resp}}\), it uses \(m_{i^*}\) to generate the key \(K_r\) (i.e. \(m_i := m_{i^*}\)) and sets \(M' := (c_{i^*}, \widetilde{c})\).

For all remaining input, \(\mathsf{DER}_{\mathsf{resp}}\) is in accordance with the specification given in Fig. 4.

In game \(\mathbf{G}^b_{\mathbf{2}}\), we simulate the generation of \(c_i\) in \(\mathsf{DER}_{\mathsf{resp}}(s_{\mathsf{resp}}, M)\) in advance by executing \(\mathsf{Challenge}(s_{\mathsf{resp}}, i^*)\). We then perform a check on the input of \(\mathsf{DER}_{\mathsf{resp}}\), and insert \(c_{i^*}\) generated during this simulation into \(M'\). Since outputting 1 in both \(\mathbf{G}^b_{\mathbf{1}}\) and \(\mathbf{G}^b_{\mathbf{2}}\) guarantees \(\mathsf{sID}^* = s_{\mathsf{resp}}\) and \(\mathsf{peer}(\mathsf{sID}^*) = i^*\), the generation of \(c_i\) by \(\mathsf{DER}_{\mathsf{resp}}(s_{\mathsf{resp}}, M)\) in \(\mathbf{G}^b_{\mathbf{1}}\) is equivalent to that simulated by \(\mathsf{Challenge}(s_{\mathsf{resp}}, i^*)\) in \(\mathbf{G}^b_{\mathbf{2}}\). As a result, the modifications introduced in \(\mathbf{G}^b_{\mathbf{2}}\) relative to \(\mathbf{G}^b_{\mathbf{1}}\) do not change the adversary's view under the condition that the game outputs 1, thus,

\[
\Pr\left[1 \leftarrow \mathbf{G}^b_{\mathbf{1}}\right] = \Pr\left[1 \leftarrow \mathbf{G}^b_{\mathbf{2}}\right].
\tag{85}
\]

<!-- PDF page 94 -->

**GAMES \(\mathbf{G}^b_{\mathbf{0}}\)-\(\mathbf{G}^b_{\mathbf{13}}\)** (\(b \in \{0,1\}\))

1, \(cnt := 0\), \(\mathsf{sID}^* := 0\) \
2, \(\mathsf{H}_{\mathsf{init}}\), \(\mathsf{H}_{\mathsf{resp}}\), \(\mathsf{H} \xleftarrow{\$} \mathrm{Fcs}[\{0,1\}^*, \mathcal{K}]\), \(\mathsf{G} \xleftarrow{\$} \mathrm{Fcs}[\mathcal{M}, \mathcal{R}]\) \
&emsp;\(s_{\mathsf{resp}} \xleftarrow{\$} \{1, \ldots, S\}\), \(i^* \xleftarrow{\$} \{1, \ldots, N\}\) //\(\mathbf{G}^b_{\mathbf{1}}\)-\(\mathbf{G}^b_{\mathbf{13}}\) \
&emsp;\(\mathsf{G} := \mathsf{G}_{\mathrm{good}}\) //\(\mathbf{G}^b_{\mathbf{5}}\)-\(\mathbf{G}^b_{\mathbf{7}}\) \
&emsp;\(k^* \xleftarrow{\$} \mathcal{K}\) //\(\mathbf{G}^b_{\mathbf{10}}\)-\(\mathbf{G}^b_{\mathbf{13}}\) \
&emsp;\(r^* \xleftarrow{\$} \mathcal{R}\) //\(\mathbf{G}^b_{\mathbf{11}}\)-\(\mathbf{G}^b_{\mathbf{13}}\) \
3, **for** \(i \in \{1, \ldots, N\}\) \
&emsp;\((pk_i, sk_i) \leftarrow \Pi_{\mathrm{PKE}}.\mathsf{KeyGen}\), \(s_i \xleftarrow{\$} \mathcal{M}\) \
&emsp;\(sk'_i := (sk_i, s_i)\), \(crp[i] := \) **false** \
&emsp;**end for** \
&emsp;**run** \(\mathsf{Challenge}(s_{\mathsf{resp}}, i^*)\) //\(\mathbf{G}^b_{\mathbf{2}}\)-\(\mathbf{G}^b_{\mathbf{13}}\) \
4, \(b' \leftarrow \mathcal{A}^{\mathcal{O}_{\mathrm{AKE}}, \mathsf{H}_{\mathsf{init}}, \mathsf{H}_{\mathsf{resp}}, \mathsf{G}, \mathsf{H}}(pk_1, \ldots, pk_N)\) \
5, **if** \(\mathsf{sID}^*\) is not fresh, **return** 0 \
&emsp;**if** \(\mathfrak{M}(\mathsf{sID}^*) \neq \emptyset \vee \mathsf{role}[\mathsf{sID}^*] = \mathsf{initiator}\), **return** 0 //\(\mathbf{G}^b_{\mathbf{0}}\)-\(\mathbf{G}^b_{\mathbf{13}}\) \
&emsp;**if** \(\mathsf{sID}^* \neq s_{\mathsf{resp}} \vee \mathsf{peer}[\mathsf{sID}^*] \neq i^*\), **return** 0 //\(\mathbf{G}^b_{\mathbf{1}}\)-\(\mathbf{G}^b_{\mathbf{13}}\) \
6, **return** \(b'\)

\(\mathsf{DER}_{\mathsf{resp}}(\mathsf{sID}, M)\)

1, **if** \(\mathsf{holder}[\mathsf{sID}] = \bot \vee \mathsf{sKey}[\mathsf{sID}] \neq \bot\) \
&emsp;\(\vee\) \(\mathsf{role}[\mathsf{sID}] = \mathsf{initiator}\), **return** \(\bot\) \
2, \(\mathsf{role}[\mathsf{sID}] := \mathsf{responder}\) \
3, \((j, i) := (\mathsf{holder}[\mathsf{sID}], \mathsf{peer}[\mathsf{sID}])\) \
&emsp;**Parse** \(M\) **as** \((\widetilde{pk}, c_j)\) \
&emsp;\(m_i \xleftarrow{\$} \mathcal{M}\), \(c_i := \Pi_{\mathrm{PKE}}.\mathsf{Enc}(pk_i, m_i; \mathsf{G}(m_i))\) \
&emsp;\((\widetilde{c}, K^*) = \Pi_{\mathrm{KEM}}.\mathsf{Encap}(\widetilde{pk})\), \(M' := (c_i, \widetilde{c})\) \
&emsp;**if** \(\mathsf{sID} \neq s_{\mathsf{resp}}\), \(c_i = c_{i^*}\); \(K_r \xleftarrow{\$} \mathcal{K}\) //\(\mathbf{G}^b_{\mathbf{9}}\)-\(\mathbf{G}^b_{\mathbf{13}}\) \
&emsp;**if** \(\mathsf{sID} = s_{\mathsf{resp}}\); \(m_i := m_{i^*}\), \(M' := (c_{i^*}, \widetilde{c})\) //\(\mathbf{G}^b_{\mathbf{2}}\)-\(\mathbf{G}^b_{\mathbf{13}}\) \
&emsp;**if** \(\mathsf{sID} = s_{\mathsf{resp}}\), \(K_r := k^*\) //\(\mathbf{G}^b_{\mathbf{10}}\)-\(\mathbf{G}^b_{\mathbf{13}}\) \
&emsp;**if** \(\mathsf{sID} = s_{\mathsf{resp}}\), \(K_r := 0\) //\(\mathbf{G}^b_{\mathbf{13}}\) \
&emsp;\((\mathsf{sent}[\mathsf{sID}], \mathsf{rece}[\mathsf{sID}]) := (M', M)\) \
&emsp;**if** \(\mathsf{sID} = s_{\mathsf{resp}}\), \(s_{\mathsf{resp}}\) has a match; \(K_r \xleftarrow{\$} \mathcal{K}\) //\(\mathbf{G}^b_{\mathbf{9}}\)-\(\mathbf{G}^b_{\mathbf{13}}\) \
&emsp;**if** \(j = i^*\), \(i \neq i^*\), \(K_r := \mathsf{H}_2(m_i, c_j, K^*, i, j, M, M')\) //\(\mathbf{G}^b_{\mathbf{7}}\)-\(\mathbf{G}^b_{\mathbf{13}}\) \
&emsp;**if** \(j = i^*\), \(i = i^*\), \(K_r := \mathsf{H}_3(c_i, c_j, K^*, i, j, M, M')\) //\(\mathbf{G}^b_{\mathbf{7}}\)-\(\mathbf{G}^b_{\mathbf{13}}\) \
&emsp;\(m'_j := \Pi_{\mathrm{PKE}}.\mathsf{Dec}(sk_j)\) \
&emsp;**if** \(m'_j = \bot \vee \Pi_{\mathrm{PKE}}.\mathsf{Enc}(pk_j, m_j; \mathsf{G}(m'_j)) \neq c_j\) \
&emsp;&emsp;\(K_r := \mathsf{H}_{\mathsf{resp}}(s_j, m_i, c_j, K^*, i, j, M, M')\) \
&emsp;&emsp;**if** \(j = i^*\), \(K_r := \mathsf{F}_{\mathsf{R}}(m_i, c_j, K^*, i, j, M, M')\) //\(\mathbf{G}^b_{\mathbf{4}}\)-\(\mathbf{G}^b_{\mathbf{13}}\) \
&emsp;**else** \(K_r := \mathsf{H}(m_i, m'_j, K^*, i, j, M, M')\) \
&emsp;\(\mathsf{sKey}[\mathsf{sID}] := K_i\) \
&emsp;**return** \(M'\)

\(\mathsf{INIT}(\mathsf{sID})\)

1, **if** \(\mathsf{holder}[\mathsf{sID}] = \bot \vee \mathsf{sent}[\mathsf{sID}] \neq \bot\), **return** \(\bot\) \
2, \(\mathsf{role}[\mathsf{sID}] := \mathsf{initiator}\) \
3, \((i, j) := (\mathsf{holder}[\mathsf{sID}], \mathsf{peer}[\mathsf{sID}])\) \
&emsp;\((M, st) \leftarrow \mathsf{GC}\text{-}\mathsf{AKE}.\mathsf{Init}(sk_i, pk_j)\) \
&emsp;\((\mathsf{sent}[\mathsf{sID}], \mathsf{st}[\mathsf{sID}]) := (M, st)\) \
&emsp;**return** \(M\)

\(\mathsf{DER}_{\mathsf{init}}(\mathsf{sID}, M')\)

1, **if** \(\mathsf{holder}[\mathsf{sID}] = \bot \vee \mathsf{st}[\mathsf{sID}] = \bot \vee \mathsf{sKey}[\mathsf{sID}] \neq \bot\) \
&emsp;&emsp;**return** \(\bot\) \
2, \((i, j) := (\mathsf{holder}[\mathsf{sID}], \mathsf{peer}[\mathsf{sID}])\) \
&emsp;**Parse** \(\mathsf{st}[\mathsf{sID}]\) **as** \((M = (\widetilde{pk}, c_j), \widetilde{sk}, m_j)\) \
&emsp;\(\mathsf{rece}[\mathsf{sID}] := M'\) \
&emsp;**if** \(\mathsf{sID}\) and \(s_{\mathsf{resp}}\) are matching; \(K_i \xleftarrow{\$} \mathcal{K}\) //\(\mathbf{G}^b_{\mathbf{9}}\)-\(\mathbf{G}^b_{\mathbf{13}}\) \
&emsp;**Parse** \(M'\) **as** \((c_i, \widetilde{c})\) \
&emsp;**if** \(i = i^*\), \(j \neq i^*\), \(K_i := \mathsf{H}_1(c_i, m_j, K', i, j, M, M')\) //\(\mathbf{G}^b_{\mathbf{7}}\)-\(\mathbf{G}^b_{\mathbf{13}}\) \
&emsp;**if** \(i = i^*\), \(j = i^*\), \(K_i := \mathsf{H}_3(c_i, c_j, K', i, j, M, M')\) //\(\mathbf{G}^b_{\mathbf{7}}\)-\(\mathbf{G}^b_{\mathbf{13}}\) \
&emsp;\(m'_i := \Pi_{\mathrm{PKE}}.\mathsf{Dec}(sk_i, c_i)\) \
&emsp;\(K' := \Pi_{\mathrm{KEM}}.\mathsf{Decap}(\widetilde{sk}, \widetilde{c})\) \
&emsp;**if** \(m'_i = \bot \vee \Pi_{\mathrm{PKE}}.\mathsf{Enc}(pk_i, m'_i; \mathsf{G}(m'_i)) \neq c_i\) \
&emsp;&emsp;\(K_i := \mathsf{H}_{\mathsf{init}}(s_i, c_i, m_j, \widetilde{c}, i, j, M, M')\) \
&emsp;&emsp;**if** \(i = i^*\), \(K_i := \mathsf{F}_{\mathsf{I}}(c_i, m_j, \widetilde{c}, i, j, M, M')\) //\(\mathbf{G}^b_{\mathbf{4}}\)-\(\mathbf{G}^b_{\mathbf{13}}\) \
&emsp;**else** \(K_i := \mathsf{H}(m'_i, m_j, K', i, j, M, M')\) \
&emsp;\(\mathsf{sKey}[\mathsf{sID}] := K_i\)

\(\mathsf{TEST}(\mathsf{sID})\) //only one query

1, \(\mathsf{sID}^* := \mathsf{sID}\) //test session's id \
2, **if** \(\mathsf{sKey}[\mathsf{sID}^*] = \bot\), **return** \(\bot\) \
3, \(K_0^* := \mathsf{sKey}[\mathsf{sID}^*]\), \(K_1^* \xleftarrow{\$} \mathcal{K}\) \
&emsp;\(K_0^* := k^*\), \(K_1^* \xleftarrow{\$} \mathcal{K}\) //\(\mathbf{G}^b_{\mathbf{12}}\)-\(\mathbf{G}^b_{\mathbf{13}}\) \
4, **return** \(K_b^*\)

\(\mathsf{CORRUPT}(i \in \{1, \ldots, N\})\)

\(crp[i] := \) **true** \
**if** \(i = i^*\), **return** 0 //\(\mathbf{G}^b_{\mathbf{3}}\)-\(\mathbf{G}^b_{\mathbf{13}}\) \
**return** \((sk_i, s_i)\)

\(\mathsf{Challenge}(s_{\mathsf{resp}}, i^*)\)

1, \(m_{i^*} \xleftarrow{\$} \mathcal{M}\) \
2, \(c_{i^*} = \Pi_{\mathrm{PKE}}.\mathsf{Enc}(pk_{i^*}, m_{i^*}, \mathsf{G}(m_{i^*}))\) \
&emsp;\(c_{i^*} = \Pi_{\mathrm{PKE}}.\mathsf{Enc}(pk_{i^*}, m_{i^*}; r^*)\) //\(\mathbf{G}^b_{\mathbf{11}}\)-\(\mathbf{G}^b_{\mathbf{13}}\)

**Fig. 14:** Games \(\mathbf{G}^b_{\mathbf{0}}\) to \(\mathbf{G}^b_{\mathbf{13}}\) used in the proof of Lemma 7. Here for brevity, we only list the oracles \(\mathsf{TEST}\), \(\mathsf{CORRUPT}\), \(\mathsf{INIT}\), \(\mathsf{DER}_{\mathsf{resp}}\) and \(\mathsf{DER}_{\mathsf{init}}\) that need to be modified in our game sequence. The definitions of all other unlisted oracles are identical to those given in Fig. 4.

<!-- PDF page 95 -->

**Game \(\mathbf{G}^b_{\mathbf{3}}\):** This game is the same as \(\mathbf{G}^b_{\mathbf{2}}\), except that the oracle \(\mathsf{CORRUPT}\) directly returns 0 for the input \(i^*\).

Notice that outputting 1 in \(\mathbf{G}^b_{\mathbf{2}}\) ensures \(\mathfrak{M}(\mathsf{sID}^*) = \emptyset\), \(\mathsf{role}[\mathsf{sID}^*] = \mathsf{responder}\), \(\mathsf{sID}^* = s_{\mathsf{resp}}\), \(\mathsf{peer}(\mathsf{sID}^*) = i^*\), and \(\mathsf{sID}^*\) is fresh. Therefore, by Definition 11, the game outputting 1 implies that the adversary \(\mathcal{A}\) never queries \(\mathsf{CORRUPT}\) with \(i^*\) to get the long-term secret key \(sk_{i^*}\). That is to say, under the condition that the game outputting 1, \(\mathcal{A}\) cannot detect our modification to \(\mathsf{CORRUPT}\). Thus

\[
\Pr\left[1 \leftarrow \mathbf{G}^b_{\mathbf{2}}\right] = \Pr\left[1 \leftarrow \mathbf{G}^b_{\mathbf{3}}\right].
\tag{86}
\]

**Game \(\mathbf{G}^b_{\mathbf{4}}\):** This game introduces two new random oracles \(\mathsf{F}_{\mathsf{R}}\) and \(\mathsf{F}_{\mathsf{I}}\), and modifies the keys produced by \(\mathsf{DER}_{\mathsf{resp}}\) and \(\mathsf{DER}_{\mathsf{init}}\). For \(\mathsf{DER}_{\mathsf{resp}}(\mathsf{sID}, M)\), if \(\mathsf{holder}[\mathsf{sID}] = i^*\) and decryption of \(c_j\) fails, \(K_r := \mathsf{F}_{\mathsf{R}}(m_i, c_j, K^*, i, j, M, M')\); for \(\mathsf{DER}_{\mathsf{init}}(\mathsf{sID}, M')\), if \(\mathsf{holder}[\mathsf{sID}] = i^*\) and decryption of \(c_i\) fails, \(K_i := \mathsf{F}_{\mathsf{I}}(c_i, m_j, \widetilde{c}, i, j, M, M')\).

It is easy to see that these two games are equivalent, if oracles \(\mathsf{H}_{\mathsf{resp}}\) and \(\mathsf{H}_{\mathsf{init}}\) are never queried with input \((s_{i^*}, \cdots)\) during the running of the adversary \(\mathcal{A}\). Since in both \(\mathbf{G}^b_{\mathbf{3}}\) and \(\mathbf{G}^b_{\mathbf{4}}\), \(s_{i^*}\) is uniformly sampled from \(\mathcal{M}\) and the running of \(\mathcal{A}\) no longer depends on \(s_{i^*}\), we have

\[
\left\lvert \Pr\left[1 \leftarrow \mathbf{G}^b_{\mathbf{3}}\right] - \Pr\left[1 \leftarrow \mathbf{G}^b_{\mathbf{4}}\right] \right\rvert \le \frac{q_{\mathsf{R}} + q_{\mathsf{I}}}{\lvert\mathcal{M}\rvert}.
\tag{87}
\]

**Game \(\mathbf{G}^b_{\mathbf{5}}\):** This game is the same as \(\mathbf{G}^b_{\mathbf{4}}\), except that \(\mathsf{G}\) is set as \(\mathsf{G}_{\mathrm{good}}\), a function with domain \(\mathcal{M}\) and codomin \(\mathcal{R}\), and \(\mathsf{G}_{\mathrm{good}}(m)\) is uniformly sampled from \(\mathcal{R}_{\mathrm{good}}(pk_{i^*}, sk_{i^*}, m)\) (Eq. (42)) for any \(m \in \mathcal{M}\). With the same analysis of the game hop \(\mathbf{G}^b_{\mathbf{7}}\) to \(\mathbf{G}^b_{\mathbf{8}}\) in the proof of Lemma 5, we have

\[
\left\lvert \Pr[1 \leftarrow \mathbf{G}^b_{\mathbf{4}}] - \Pr[1 \leftarrow \mathbf{G}^b_{\mathbf{5}}] \right\rvert \le q_{\mathsf{G}} \cdot \delta_{\mathrm{P}}.
\tag{88}
\]

**Game \(\mathbf{G}^b_{\mathbf{6}}\):** Unlike game \(\mathbf{G}^b_{\mathbf{5}}\), this game modifies the definition of random oracle \(\mathsf{H}\) as follows.

\[
\begin{aligned}
& \mathsf{H}(m_1, m_2, K, i, j, M, M') \\
& = \begin{cases}
\mathsf{H}_1(\Pi_{\mathrm{PKE}}.\mathsf{Enc}(pk_{i^*}, m_1; \mathsf{G}(m_1)), m_2, K, i, j, M, M') & i = i^*, j \neq i^*, \\
\mathsf{H}_2(m_1, \Pi_{\mathrm{PKE}}.\mathsf{Enc}(pk_{i^*}, m_2; \mathsf{G}(m_2)), K, i, j, M, M') & i \neq i^*, j = i^*, \\
\mathsf{H}_3\left(\begin{matrix} \Pi_{\mathrm{PKE}}.\mathsf{Enc}(pk_{i^*}, m_1; \mathsf{G}(m_1)), \\ \Pi_{\mathrm{PKE}}.\mathsf{Enc}(pk_{i^*}, m_2; \mathsf{G}(m_2)), K, i, j, M, M' \end{matrix}\right) & i = i^*, j = i^*, \\
\mathsf{H}_4(m_1, m_2, K, i, j, M, M') & \text{otherwise.}
\end{cases}
\end{aligned}
\tag{89}
\]

In addition, \(\mathbf{G}^b_{\mathbf{6}}\) also modifies the definition of random oracles \(\mathsf{F}_{\mathsf{I}}\) and \(\mathsf{F}_{\mathsf{R}}\) as follows.

\[
\begin{aligned}
\mathsf{F}_{\mathsf{I}}(c, m, K, i, j, M, M') &= \begin{cases}
\mathsf{F}^1_{\mathsf{I}}(c, \Pi_{\mathrm{PKE}}.\mathsf{Enc}(pk_{i^*}, m; \mathsf{G}(m)), K, i, j, M, M') & i = j = i^*, \\
\mathsf{F}^2_{\mathsf{I}}(c, m, K, i, j, M, M') & \text{otherwise,}
\end{cases} \\
\mathsf{F}_{\mathsf{R}}(m, c, K, i, j, M, M') &= \begin{cases}
\mathsf{F}^1_{\mathsf{R}}(\Pi_{\mathrm{PKE}}.\mathsf{Enc}(pk_{i^*}, m; \mathsf{G}(m)), c, K, i, j, M, M') & i = j = i^*, \\
\mathsf{F}^2_{\mathsf{R}}(m, c, K, i, j, M, M') & \text{otherwise.}
\end{cases}
\end{aligned}
\tag{90}
\]

<!-- PDF page 96 -->

In the above definitions, \(\mathsf{H}_1\), \(\mathsf{H}_2\), \(\mathsf{H}_3\), \(\mathsf{H}_4\), \(\mathsf{F}^1_{\mathsf{I}}\), \(\mathsf{F}^2_{\mathsf{I}}\), \(\mathsf{F}^1_{\mathsf{R}}\), and \(\mathsf{F}^2_{\mathsf{R}}\) are fresh random oracles cannot be directly accessed by the adversary \(\mathcal{A}\).

Notice that \(\mathsf{G}\) has been set as \(\mathsf{G}_{\mathrm{good}}\) in games \(\mathbf{G}^b_{\mathbf{5}}\) and \(\mathbf{G}^b_{\mathbf{6}}\), where \(\mathsf{G}_{\mathrm{good}}(m)\) is uniformly sampled from \(\mathcal{R}_{\mathrm{good}}(pk_{i^*}, sk_{i^*}, m)\) for any \(m \in \mathcal{M}\). Hence, by the definition of \(\mathcal{R}_{\mathrm{good}}(pk_{i^*}, sk_{i^*}, m)\) given in Eq. (42), we can conclude that the function \(g(\cdot) := \Pi_{\mathrm{PKE}}.\mathsf{Enc}(pk_{i^*}, \cdot; \mathsf{G}(\cdot))\) is an injective function. Thus, by the basic rules of random oracles, game \(\mathbf{G}^b_{\mathbf{6}}\) is only a conceptual change and

\[
\Pr\left[1 \leftarrow \mathbf{G}^b_{\mathbf{5}}\right] = \Pr\left[1 \leftarrow \mathbf{G}^b_{\mathbf{6}}\right].
\tag{91}
\]

**Game \(\mathbf{G}^b_{\mathbf{7}}\):** This game is the same as \(\mathbf{G}^b_{\mathbf{6}}\), except that it modifies the keys produced by \(\mathsf{DER}_{\mathsf{resp}}\) and \(\mathsf{DER}_{\mathsf{init}}\) as follows.

- For \(\mathsf{DER}_{\mathsf{resp}}(\mathsf{sID}, M)\), if \(j = i^*\), and \(i \neq i^*\) the key \(K_r\) is directly set to \(\mathsf{H}_2(m_i, c_j, K^*, i, j, M, M')\). Here \((j, i) = (\mathsf{holder}[\mathsf{sID}], \mathsf{peer}[\mathsf{sID}])\).
- For \(\mathsf{DER}_{\mathsf{resp}}(\mathsf{sID}, M)\), if \(j = i^*\), and \(i = i^*\) the key \(K_r\) is directly set to \(\mathsf{H}_3(c_i, c_j, K^*, i, j, M, M')\). Here \((j, i) = (\mathsf{holder}[\mathsf{sID}], \mathsf{peer}[\mathsf{sID}])\).
- For \(\mathsf{DER}_{\mathsf{init}}(\mathsf{sID}, M')\), if \(i = i^*\), and \(j \neq i^*\), the key \(K_i\) is directly set to \(\mathsf{H}_1(c_i, m_j, K', i, j, M, M')\). Here \((i, j) = (\mathsf{holder}[\mathsf{sID}], \mathsf{peer}[\mathsf{sID}])\).
- For \(\mathsf{DER}_{\mathsf{init}}(\mathsf{sID}, M')\), if \(i = i^*\), and \(j = i^*\), the key \(K_i\) is directly set to \(\mathsf{H}_3(c_i, c_j, K', i, j, M, M')\). Here \((i, j) = (\mathsf{holder}[\mathsf{sID}], \mathsf{peer}[\mathsf{sID}])\).

In this game, the secret key \(sk_{i^*}\) is no longer used to generated the final key \(K_r/K_i\).

In game \(\mathbf{G}^b_{\mathbf{6}}\), the final key produced by \(\mathsf{DER}_{\mathsf{resp}}\) for the input \((\mathsf{sID}, M)\) where \(M = (\widetilde{pk}, c_j)\), \((j, i) = (\mathsf{holder}[\mathsf{sID}], \mathsf{peer}[\mathsf{sID}])\) and \(j = i^*\) is

\[
K_r = \begin{cases}
\mathsf{F}^2_{\mathsf{R}}(m_i, c_j, K^*, i, j, M, M') & j = i^*, i \neq i^*, c_j \text{ decryption fails} & (\textbf{Branch 1}), \\
\mathsf{H}_2(m_i, c_j, K^*, i, j, M, M') & j = i^*, i \neq i^*, c_j \text{ decryption succeeds} & (\textbf{Branch 2}), \\
\mathsf{F}^1_{\mathsf{R}}(c_i, c_j, K^*, i, j, M, M') & j = i^*, i = i^*, c_j \text{ decryption fails} & (\textbf{Branch 3}), \\
\mathsf{H}_3(c_i, c_j, K^*, i, j, M, M') & j = i^*, i = i^*, c_j \text{ decryption succeeds} & (\textbf{Branch 4}).
\end{cases}
\]

Similarly, the final key produced by \(\mathsf{DER}_{\mathsf{init}}\) in game \(\mathbf{G}^b_{\mathbf{6}}\) for the input \((\mathsf{sID}, M')\) where \(M' = (c_i, c^*)\), \((i, j) = (\mathsf{holder}[\mathsf{sID}], \mathsf{peer}[\mathsf{sID}])\) and \(i = j^*\) is

\[
K_i = \begin{cases}
\mathsf{F}^2_{\mathsf{I}}(c_i, m_j, K', i, j, M, M') & i = i^*, j \neq i^*, c_i \text{ decryption fails} & (\textbf{Branch 5}), \\
\mathsf{H}_1(c_i, m_j, K', i, j, M, M') & i = i^*, j \neq i^*, c_i \text{ decryption succeeds} & (\textbf{Branch 6}), \\
\mathsf{F}^1_{\mathsf{I}}(c_i, c_j, K', i, j, M, M') & i = i^*, j = i^*, c_i \text{ decryption fails} & (\textbf{Branch 7}), \\
\mathsf{H}_3(c_i, c_j, K', i, j, M, M') & i = i^*, j = i^*, c_i \text{ decryption succeeds} & (\textbf{Branch 8}).
\end{cases}
\]

In the above equations, "\(c\) decryption fails" means \(\Pi_{\mathrm{PKE}}.\mathsf{Dec}(sk_{i^*}, c) = \bot\), or \(m := \Pi_{\mathrm{PKE}}.\mathsf{Dec}(sk_{i^*}, c) \neq \bot\) together with \(\Pi_{\mathrm{PKE}}.\mathsf{Enc}(pk_{i^*}, m; \mathsf{G}(m)) \neq c\). In contrast, "\(c\) decryption succeeds" means \(m := \Pi_{\mathrm{PKE}}.\mathsf{Dec}(sk_{i^*}, c) \neq \bot\) together with \(\Pi_{\mathrm{PKE}}.\mathsf{Enc}(pk_{i^*}, m; \mathsf{G}(m)) = c\).

We first focus on **Branch 1** and **2**, for which the inputs to \(\mathsf{F}^2_{\mathsf{R}}\) and \(\mathsf{H}_2\) are disjoint. Concretely, the input \(c_j\) to \(\mathsf{F}^2_{\mathsf{R}}\) always incurs decryption failure, while the input \(c_j\) to \(\mathsf{H}_2\) always decrypts correctly. Note that the adversary \(\mathcal{A}\) can only obtain

<!-- PDF page 97 -->

outputs of \(\mathsf{H}_2\) by querying \(\mathsf{H}\) or \(\mathsf{CORRUPT}\), but by the definition of \(\mathsf{H}\) given in Eq. (89), and the fact that \(\mathsf{G}\) is replaced by \(\mathsf{G}_{\mathrm{good}}\), \(\mathcal{A}\) can never obtain \(\mathsf{H}_2(m, c, \cdots)\) where \(c\) incurs decryption failure. Furthermore, by the definition of \(\mathsf{DER}_{\mathsf{resp}}\), \(\mathsf{F}^2_{\mathsf{R}}\) is only used to generate a key when \(c_j\) fails decryption. Therefore, even if \(\mathcal{A}\) is allowed to query \(\mathsf{CORRUPT}\), it can never obtain \(\mathsf{F}^2_{\mathsf{R}}(m, c, \cdots)\) where \(c\) decrypts correctly. It follows that the input domain of \(\mathsf{F}^2_{\mathsf{R}}\) and \(\mathsf{H}_2\) are disjoint in game \(\mathbf{G}^b_{\mathbf{6}}\). We can hence equivalently merge **Branch 1** and **2**: whenever \(j = i^*\) and \(i \neq i^*\), we directly set \(K_r := \mathsf{H}_2(m_i, c_j, K^*, i, j, M, M')\), removing the step that uses the secret key \(sk_{i^*}\) to verify whether \(c_j\) decrypts correctly. The analysis for **Branch 5** and **6** is analogous to that for **Branch 1** and **2**, and these two branches can also be merged with responses returned from \(\mathsf{H}_1\), again without relying on \(sk_{i^*}\).

We now turn to **Branch 3**, **4**, **7**, and **8**. First, the ciphertext \(c_i\) in **Branch 4** always decrypts correctly, since inside \(\mathsf{DER}_{\mathsf{resp}}\), \(c_i = \Pi_{\mathrm{PKE}}.\mathsf{Enc}(pk_{i^*}, m_i; \mathsf{G}(m_i))\) and the \(\mathsf{G}\) is replaced by \(\mathsf{G}_{\mathrm{good}}\). Similarly, \(c_j\) in **Branch 8** is guaranteed to decrypt correctly, as the \(c_j\) used by \(\mathsf{DER}_{\mathsf{init}}\) is generated by \(\mathsf{INIT}\), where \(c_j = \Pi_{\mathrm{PKE}}.\mathsf{Enc}(pk_{i^*}, m_j; \mathsf{G}(m_j))\) and the \(\mathsf{G}\) is replaced by \(\mathsf{G}_{\mathrm{good}}\). Observe that for the two ciphertexts \(c_i\) and \(c_j\) involved in **Branch 3** and **7**, at least one of them results in decryption failure. Consequently, the random oracle inputs for these two branches are disjoint from those of **Branch 4** and **8**. As for \(\mathsf{H}_3\), although \(\mathcal{A}\) can obtain outputs of \(\mathsf{H}_3\) by querying \(\mathsf{H}\) or \(\mathsf{CORRUPT}\), by the definition of \(\mathsf{H}\) given in Eq. (89), and the fact that \(\mathsf{G}\) is replaced by \(\mathsf{G}_{\mathrm{good}}\), \(\mathcal{A}\) can never obtain \(\mathsf{H}_3(c, c', \cdots)\) where either \(c\) or \(c'\) fails decryption. Regarding \(\mathsf{F}^1_{\mathsf{R}}\) and \(\mathsf{F}^1_{\mathsf{I}}\), \(\mathcal{A}\) can only learn their outputs indirectly by querying \(\mathsf{CORRUPT}\). From Eq. (90) and the definitions of \(\mathsf{DER}_{\mathsf{resp}}\) and \(\mathsf{DER}_{\mathsf{init}}\), any \(\mathsf{F}^1_{\mathsf{R}}(c, c', \cdots)\) obtained by \(\mathcal{A}\) must satisfy that \(c\) decrypts correctly while \(c'\) incurs decryption failure; in contrast, any \(\mathsf{F}^1_{\mathsf{I}}(c, c', \cdots)\) obtained by \(\mathcal{A}\) must satisfy that \(c\) incurs decryption failure while \(c'\) decrypts correctly. This implies that the input domains of \(\mathsf{H}_3\) \(\mathsf{F}^1_{\mathsf{R}}\) and \(\mathsf{F}^1_{\mathsf{I}}\) are pairwise disjoint in game \(\mathbf{G}^b_{\mathbf{6}}\). We can hence equivalently merge **Branch 3**, **4**, **7**, and **8**: we directly use \(\mathsf{H}_3\) to generate \(K_r\) or \(K_i\) when \(i = j = i^*\), removing the step that uses \(sk_{i^*}\) to verify whether \(c_i\) and \(c_j\) decrypts correctly. Combining the above analysis for **Branch 1** to **8**, \(K_r\) and \(K_i\) can be equivalently generated as follows:

\[
\begin{aligned}
K_r &= \begin{cases}
\mathsf{H}_2(m_i, c_j, K^*, i, j, M, M') & j = i^*, i \neq i^*, \\
\mathsf{H}_3(c_i, c_j, K^*, i, j, M, M') & j = i^*, i = i^*,
\end{cases} \\
K_i &= \begin{cases}
\mathsf{H}_1(c_i, m_j, K', i, j, M, M') & i = i^*, j \neq i^*, \\
\mathsf{H}_3(c_i, c_j, K', i, j, M, M') & i = i^*, j = i^*.
\end{cases}
\end{aligned}
\]

This exactly matches the construction of game \(\mathbf{G}^b_{\mathbf{7}}\), leading to

\[
\Pr\left[1 \leftarrow \mathbf{G}^b_{\mathbf{6}}\right] = \Pr\left[1 \leftarrow \mathbf{G}^b_{\mathbf{7}}\right].
\tag{92}
\]

**Game \(\mathbf{G}^b_{\mathbf{8}}\):** In this game, we switch back to using \(\mathsf{G} \xleftarrow{\$} \mathrm{Fcs}[\mathcal{M}, \mathcal{R}]\) instead of \(\mathsf{G}_{\mathrm{good}}\). With the same analysis of the game hop \(\mathbf{G}^b_{\mathbf{7}}\) to \(\mathbf{G}^b_{\mathbf{8}}\) in the proof of Lemma 5,

\[
\left\lvert \Pr[1 \leftarrow \mathbf{G}^b_{\mathbf{7}}] - \Pr[1 \leftarrow \mathbf{G}^b_{\mathbf{8}}] \right\rvert \le q_{\mathsf{G}} \cdot \delta_{\mathrm{P}}.
\tag{93}
\]

**Game \(\mathbf{G}^b_{\mathbf{9}}\):** This game is the same as \(\mathbf{G}^b_{\mathbf{8}}\), except that it modifies the keys produced by \(\mathsf{DER}_{\mathsf{init}}\) and \(\mathsf{DER}_{\mathsf{resp}}\):

<!-- PDF page 98 -->

- For \(\mathsf{DER}_{\mathsf{resp}}\) with input \((\mathsf{sID} \neq s_{\mathsf{resp}}, M')\), if the ciphertext \(c_i\) equals \(c_{i^*}\), it directly sets \(K_r\) as a uniformly random value of \(\mathcal{K}\).
- For \(\mathsf{DER}_{\mathsf{resp}}\) with input \((s_{\mathsf{resp}}, M)\), if there exists a \(\mathsf{sID} \neq s_{\mathsf{resp}}\) such that \(\mathsf{sID}\) and \(s_{\mathsf{resp}}\) become matching after performing the assignment \((\mathsf{sent}(s_{\mathsf{resp}}), \mathsf{rece}(s_{\mathsf{resp}})) := (M', M)\), it directly sets \(K_i\) as a uniformly random value of \(\mathcal{K}\).
- For \(\mathsf{DER}_{\mathsf{init}}\) with input \((\mathsf{sID}, M')\), if \(\mathsf{sID}\) and \(s_{\mathsf{resp}}\) become matching after performing the assignment \(\mathsf{rece}(\mathsf{sID}) := M'\), it sets \(K_i\) as a uniformly random value of \(\mathcal{K}\).

These modifications are introduced to guarantee that sessions distinct from \(s_{\mathsf{resp}}\) never query the random oracle with the same \((M, M')\) used by \(s_{\mathsf{resp}}\) for generating the final key; this property will be used in our subsequent game transitions.

Notice that outputting 1 in \(\mathbf{G}^b_{\mathbf{8}}\) ensures \(\mathfrak{M}(\mathsf{sID}^*) = \emptyset\), \(\mathsf{role}[\mathsf{sID}^*] = \mathsf{responder}\), and \(\mathsf{sID}^* = s_{\mathsf{resp}}\). Hence, on the event that the game outputs 1, the adversary \(\mathcal{A}\) cannot detect the latter two modifications made in game \(\mathbf{G}^b_{\mathbf{9}}\). Regarding the first modification, since \(c_i\) is honestly generated, the probability that it also produce \(c_{i^*}\) is at most \(\gamma(\Pi_{\mathrm{PKE}}.\mathsf{Enc})\), and hence we have

\[
\left\lvert \Pr[1 \leftarrow \mathbf{G}^b_{\mathbf{8}}] - \Pr[1 \leftarrow \mathbf{G}^b_{\mathbf{9}}] \right\rvert \le S \cdot \gamma(\Pi_{\mathrm{PKE}}.\mathsf{Enc}).
\tag{94}
\]

**Game \(\mathbf{G}^b_{\mathbf{10}}\):** This game is the same as \(\mathbf{G}^b_{\mathbf{9}}\), except that in \(\mathsf{DER}_{\mathsf{resp}}(s_{\mathsf{resp}}, M')\) it no longer performs \(m_i := m_{i^*}\) and directly sets \(K_r := k^*\). Here \(k^*\) is a fresh uniformly random value in \(\mathcal{K}\) sampled at the game begining. Note that in this game, the plaintext \(m_{i^*}\) is no longer used by \(\mathsf{DER}_{\mathsf{resp}}(s_{\mathsf{resp}}, M)\) to generated the final key \(K_r\).

Let \((j, i) := (\mathsf{holder}[\mathsf{sID}], \mathsf{peer}[\mathsf{sID}])\). Define \(\mathsf{Error}\) as the event such that, just after the query \(\mathsf{DER}_{\mathsf{resp}}(s_{\mathsf{resp}}, M)\) finishes the assignment \((\mathsf{sent}(s_{\mathsf{resp}}), \mathsf{rece}(s_{\mathsf{resp}})) := (M', M)\), there exists a session \(\mathsf{sID} \neq s_{\mathsf{resp}}\) for which \(\mathsf{sID}\) and \(s_{\mathsf{resp}}\) constitute a matching session pair. Now, according to the definition of game \(\mathbf{G}^b_{\mathbf{9}}\), the final key \(K_r\) generated by \(\mathsf{DER}_{\mathsf{resp}}(s_{\mathsf{resp}}, M = (\widetilde{pk}, c_j))\) in this game is:

\[
K_r = \begin{cases}
k \xleftarrow{\$} \mathcal{K} & \mathsf{Error} \text{ occurs}, \\
k' & \mathsf{Error} \text{ does not occur},
\end{cases}
\]

where

\[
k' := \begin{cases}
\mathsf{H}_{\mathsf{resp}}(s_j, m_{i^*}, c_j, K^*, i, j, M, M') & j \neq i^*, i = i^*, c_j \text{ decryption fails}, \\
\mathsf{H}_1(c_{i^*}, m'_j, K^*, i, j, M, M') & j \neq i^*, i = i^*, c_j \text{ decryption succeeds}, \\
\mathsf{H}_3(c_{i^*}, c_j, K^*, i, j, M, M') & j = i^*, i = i^*, \\
\mathsf{H}_{\mathsf{resp}}(s_j, m_{i^*}, c_j, K^*, i, j, M, M') & j \neq i^*, i \neq i^*, c_j \text{ decryption fails}, \\
\mathsf{H}_4(m_{i^*}, m'_j, K^*, i, j, M, M') & j \neq i^*, i \neq i^*, c_j \text{ decryption succeeds}, \\
\mathsf{H}_2(m_{i^*}, c_j, K^*, i, j, M, M') & j = i^*, i \neq i^*.
\end{cases}
\tag{95}
\]

In game \(\mathbf{G}^b_{\mathbf{9}}\), \(\neg\mathsf{Error}\) implies that just after executing \(\mathsf{DER}_{\mathsf{resp}}(s_{\mathsf{resp}}, M)\), \(s_{\mathsf{resp}}\) does not form a matching session with any session established prior to this execution. Consequently, for all random oracle queries submitted by \(\mathsf{DER}_{\mathsf{init}}\) to derivate key

<!-- PDF page 99 -->

before this execution, the value \((M, M')\) contained in these queries must differ from the \((M, M')\) used by \(s_{\mathsf{resp}}\). We recall that the first and third modifications introduced in \(\mathbf{G}^b_{\mathbf{9}}\) further guarantee that the \((M, M')\) appearing in key-derivation random oracle queries issued by \(\mathsf{DER}_{\mathsf{resp}}\) and subsequent \(\mathsf{DER}_{\mathsf{init}}\) is distinct from the \((M, M')\) used by \(s_{\mathsf{resp}}\). Therefore, conditioned on \(\neg\mathsf{Error}\), the adversary \(\mathcal{A}\) cannot obtain \(k'\) via the strategy of first querying \(\mathsf{DER}_{\mathsf{init}}\) or \(\mathsf{DER}_{\mathsf{resp}}\) and then querying \(\mathsf{REVEAL}\). Instead, \(\mathcal{A}\) can only obtain \(k'\) either by querying \(\mathsf{H}_{\mathsf{resp}}\) with input \((*, m_{i^*}, \cdots)\), or by querying \(\mathsf{H}\) with input \((m, \cdots)\) where \(m = m_{i^*}\) or \(m \neq m_{i^*} \wedge \Pi_{\mathrm{PKE}}.\mathsf{Enc}(pk_{i^*}, m; \mathsf{G}(m)) = c_{i^*}\). Define events

\(\mathsf{Bad}^b_{\mathsf{G},m^*_i}\) (\(b \in \{0,1\}\)): During the running of \(\mathcal{A}\), either \(\mathsf{H}_{\mathsf{resp}}\) is ever queried with input \((*, m_{i^*}, \cdots)\) or \(\mathsf{H}\) is ever queried with input \((m, \cdots)\) where \(m \in S_{\mathsf{G},m^*_i}\) and \(S_{\mathsf{G},m^*_i} := \{m^*_i\} \cup \{m : m \neq m_{i^*} \wedge \Pi_{\mathrm{PKE}}.\mathsf{Enc}(pk_{i^*}, m; \mathsf{G}(m)) = c_{i^*}\}\).

Here \(b\) denotes whether the oracle \(\mathsf{TEST}\) returns \(K_0^*\) or \(K_1^*\). In fact, the above analysis implies that, conditioned on \(\neg\mathsf{Error} \wedge \neg\mathsf{Bad}^b_{\mathsf{G},m^*_i}\), \(\mathcal{A}\)'s view in game \(\mathbf{G}^b_{\mathbf{9}}\) is independent of the random oracle values in all branches corresponding to \(k'\) (Eq. (95)). Consequently, these values are uniformly random in \(\mathcal{A}\)'s view, and thus \(k'\) can be equivalently replaced by

\[
k' = \begin{cases}
k_1 \xleftarrow{\$} \mathcal{K} & j \neq i^*, i = i^*, c_j \text{ decryption fails}, \\
k_2 \xleftarrow{\$} \mathcal{K} & j \neq i^*, i = i^*, c_j \text{ decryption succeeds}, \\
k_3 \xleftarrow{\$} \mathcal{K} & j = i^*, i = i^*, \\
k_4 \xleftarrow{\$} \mathcal{K} & j \neq i^*, i \neq i^*, c_j \text{ decryption fails}, \\
k_5 \xleftarrow{\$} \mathcal{K} & j \neq i^*, i \neq i^*, c_j \text{ decryption succeeds}, \\
k_6 \xleftarrow{\$} \mathcal{K} & j = i^*, i \neq i^*.
\end{cases}
\]

At this point, the operation "\(m_i := m_{i^*}\)" can be directly omitted since the generation of \(k'\) no longer uses it. Note that \(k'\) given in the above equation is obviously still a uniformly random vale over \(\mathcal{K}\). Thus, we have equivalently transitioned to the setting of game \(\mathbf{G}^b_{\mathbf{10}}\), which indicates that

\[
\begin{aligned}
\Pr\left[1 \leftarrow \mathbf{G}^b_{\mathbf{9}} \wedge \neg\mathsf{Error} \wedge \neg\mathsf{Bad}^b_{\mathsf{G},m^*_i}\right] &= \Pr\left[1 \leftarrow \mathbf{G}^b_{\mathbf{10}} \wedge \neg\mathsf{Error} \wedge \neg\mathsf{Bad}^b_{\mathsf{G},m^*_i}\right], && (96) \\
\Pr\left[\neg\mathsf{Error} \wedge \neg\mathsf{Bad}^b_{\mathsf{G},m^*_i} : \mathbf{G}^b_{\mathbf{9}}\right] &= \Pr\left[\neg\mathsf{Error} \wedge \neg\mathsf{Bad}^b_{\mathsf{G},m^*_i} : \mathbf{G}^b_{\mathbf{10}}\right]. && (97)
\end{aligned}
\]

Since the event \(\mathsf{Error}\) depends only on the game execution prior to the query \(\mathsf{DER}_{\mathsf{resp}}(s_{\mathsf{resp}}, M)\), and games \(\mathbf{G}^b_{\mathbf{9}}\) and \(\mathbf{G}^b_{\mathbf{10}}\) are identical up to that point, we have \(\Pr[\neg\mathsf{Error} : \mathbf{G}^b_{\mathbf{9}}] = \Pr[\neg\mathsf{Error} : \mathbf{G}^b_{\mathbf{10}}]\). Combining this equation with Eq. (73),

\[
\Pr\left[\neg\mathsf{Error} \wedge \mathsf{Bad}^b_{\mathsf{G},m^*_i} : \mathbf{G}^b_{\mathbf{9}}\right] = \Pr\left[\neg\mathsf{Error} \wedge \mathsf{Bad}^b_{\mathsf{G},m^*_i} : \mathbf{G}^b_{\mathbf{10}}\right].
\tag{98}
\]

<!-- PDF page 100 -->

Now we can compute

\[
\begin{aligned}
& \left\lvert \Pr\left[1 \leftarrow \mathbf{G}^b_{\mathbf{9}}\right] - \Pr\left[1 \leftarrow \mathbf{G}^b_{\mathbf{10}}\right] \right\rvert \\
\overset{(a)}{=}{} & \left\lvert \Pr\left[1 \leftarrow \mathbf{G}^b_{\mathbf{9}} \wedge \neg\mathsf{Error}\right] - \Pr\left[1 \leftarrow \mathbf{G}^b_{\mathbf{10}} \wedge \neg\mathsf{Error}\right] \right\rvert \\
\overset{(b)}{=}{} & \left\lvert \Pr\left[1 \leftarrow \mathbf{G}^b_{\mathbf{9}} \wedge \neg\mathsf{Error} \wedge \mathsf{Bad}^b_{\mathsf{G},m^*_i}\right] - \Pr\left[1 \leftarrow \mathbf{G}^b_{\mathbf{10}} \wedge \neg\mathsf{Error} \wedge \mathsf{Bad}^b_{\mathsf{G},m^*_i}\right] \right\rvert \\
\overset{(c)}{\le}{} & \Pr\left[\neg\mathsf{Error} \wedge \mathsf{Bad}^b_{\mathsf{G},m^*_i} : \mathbf{G}^b_{\mathbf{10}}\right] \\
\le{} & \Pr\left[\mathsf{Bad}^b_{\mathsf{G},m^*_i} : \mathbf{G}^b_{\mathbf{10}}\right].
\end{aligned}
\tag{99}
\]

Here, \((a)\) holds because the event that the game outputs 1 guarantees \(\mathfrak{M}(\mathsf{sID}^*) = \emptyset\) and \(\mathsf{sID}^* = s_{\mathsf{resp}}\), which implies that the event \(\mathsf{Error}\) does not occur. \((b)\) follows from Eq. (96), and \((c)\) follows from Eq. (98). Next, to compute \(\Pr[\mathsf{Bad}^b_{\mathsf{G},m^*_i} : \mathbf{G}^b_{\mathbf{10}}]\), we first define two new events as:

\(\mathsf{Bad}^b_{m^*_i}\) (\(b \in \{0,1\}\)): This event is the same as \(\mathsf{Bad}^b_{\mathsf{G},m^*_i}\), except that the set \(S_{\mathsf{G},m^*_i} := \{m^*_i\} \cup \{m : m \neq m_{i^*} \wedge \Pi_{\mathrm{PKE}}.\mathsf{Enc}(pk_{i^*}, m; \mathsf{G}(m)) = c_{i^*}\}\) is replaced by \(S_{m^*_i} := \{m^*_i\}\).

\(\mathsf{Coll}_{m^*_i}\): There exists a \(m \neq m_{i^*}\) such that \(\Pi_{\mathrm{PKE}}.\mathsf{Enc}(pk_{i^*}, m; \mathsf{G}(m)) = c_{i^*}\).

Obviously, if \(\mathsf{Coll}_{m^*_i}\) does not occur, \(\{m : m \neq m_{i^*} \wedge \Pi_{\mathrm{PKE}}.\mathsf{Enc}(pk_{i^*}, m; \mathsf{G}(m)) = c_{i^*}\}\) is an empty set and thus \(S_{\mathsf{G},m^*_i}\) and \(S_{m^*_i}\) are identical. Therefore, we have

\[
\left\lvert \Pr\left[\mathsf{Bad}^b_{\mathsf{G},m^*_i} : \mathbf{G}^b_{\mathbf{10}}\right] - \Pr\left[\mathsf{Bad}^b_{m^*_i} : \mathbf{G}^b_{\mathbf{10}}\right] \right\rvert \le \Pr\left[\mathsf{Coll}_{m^*_i} : \mathbf{G}^b_{\mathbf{10}}\right] \overset{(a)}{\le} 2 \cdot \delta_{\mathrm{P}}.
\tag{100}
\]

Here \((a)\) uses Corollary 1.

**Game \(\mathbf{G}^b_{\mathbf{11}}\):** This game is the same as \(\mathbf{G}^b_{\mathbf{10}}\), except that in \(\mathsf{Challenge}(s_{\mathsf{resp}}, i^*)\) it replaces \(\mathsf{G}(m_{i^*})\) by \(r^*\), a fresh uniformly random value in \(\mathcal{R}\).

Denote \(\mathsf{BadG}^b_{m^*_i}\) as the event that during the procedure in which \(\mathcal{A}\) produces \(b'\), \(\mathsf{G}\) is ever queried with input \(m_{i^*}\). Then, by the basic rules of random oracles, we have

\[
\begin{aligned}
\left\lvert \Pr\left[1 \leftarrow \mathbf{G}^b_{\mathbf{10}}\right] - \Pr\left[1 \leftarrow \mathbf{G}^b_{\mathbf{11}}\right] \right\rvert &\le \Pr\left[\mathsf{BadG}^b_{m^*_i} : \mathbf{G}^b_{\mathbf{11}}\right], \\
\left\lvert \Pr\left[\mathsf{Bad}^b_{m^*_i} : \mathbf{G}^b_{\mathbf{10}}\right] - \Pr\left[\mathsf{Bad}^b_{m^*_i} : \mathbf{G}^b_{\mathbf{11}}\right] \right\rvert &\le \Pr\left[\mathsf{BadG}^b_{m^*_i} : \mathbf{G}^b_{\mathbf{11}}\right].
\end{aligned}
\tag{101}
\]

As for the probability \(\Pr[\mathsf{BadG}^b_{m^*_i} : \mathbf{G}^b_{\mathbf{11}}]\), we first construt a OW-CPA adversary \(\mathcal{B}_b\) (\(b \in \{0,1\}\)) against \(\Pi_{\mathrm{PKE}}\) as follows, and then bound this probability by using \(\mathcal{B}_b\)'s advantage.

- The input of \(\mathcal{B}_b\) is \((pk_{i^*}, c_{i^*})\), where \(pk_{i^*}\) is the public key and \(c_{i^*}\) is the challenge ciphertext.
- \(\mathcal{B}_b\) runs game \(\mathbf{G}^b_{\mathbf{11}}\), simulates the random oracles on-th-fly.
- When running \(\mathsf{Challenge}(s_{\mathsf{resp}}, i^*)\), \(\mathcal{B}_b\) replaces the \((pk_{i^*}, c_{i^*})\) generated there by its own input.

<!-- PDF page 101 -->

- After \(\mathcal{A}\) returns its output \(b'\), \(\mathcal{B}_b\) uniformly samples an element from the record lists of the random oracle \(\mathsf{G}\), which we denote as \(m\), and then returns \(m\) as its final output.

We stress that although \(\mathcal{B}_b\) dose not have the secret key \(sk_{i^*}\) corresponding to \(pk_{i^*}\) and the plaintext \(m_{i^*}\), it can still run game \(\mathbf{G}^{b}_{\mathbf{11}}\) normally, as the computations of this game no longer require \(sk_{i^*}\) and \(m_{i^*}\). Obviously, for any \(b \in \{0, 1\}\), the running time of \(\mathcal{B}_b\) is roughly the same as those of \(\mathcal{A}\), and \(\mathsf{BadG}^{b}_{m_{i^*}}\) occurring implies that \(\mathcal{B}_b\) has an advantage at least \(1/(q_{\mathsf{H}} + q_{\mathsf{G}})\) to successfully guess the plaintext \(m_{i^*}\) of \(c_{i^*}\). Thus, we have

\[
\Pr\left[\mathsf{BadG}^{b}_{m_{i^*}} : \mathbf{G}^{b}_{\mathbf{11}}\right] \le (q_{\mathsf{H}} + q_{\mathsf{G}}) \cdot \mathrm{Adv}^{\text{OW-CPA}}_{\mathit{\Pi}_{\text{PKE}}}(\mathcal{B}_b). \tag{102}
\]

The probability \(\Pr[\mathsf{Bad}^{b}_{m^*_i} : \mathbf{G}^{b}_{\mathbf{11}}]\) can be similarly upper bounded, that is, there exists a OW-CPA adversary \(\mathcal{B}'_b\) (\(b \in \{0, 1\}\)) (with roughly the same running time of \(\mathcal{A}\)) against \(\mathit{\Pi}_{\text{PKE}}\) such that

\[
\Pr\left[\mathsf{Bad}^{b}_{m_{i^*}} : \mathbf{G}^{b}_{\mathbf{11}}\right] \le (q_{\mathsf{R}} + q_{\mathsf{H}}) \cdot \mathrm{Adv}^{\text{OW-CPA}}_{\mathit{\Pi}_{\text{PKE}}}(\mathcal{B}'_b). \tag{103}
\]

**Game \(\mathbf{G}^{b}_{\mathbf{12}}\):** This game is the same as \(\mathbf{G}^{b}_{\mathbf{11}}\), except that the oracle \(\textsf{TEST}\) directly sets \(K_0^*\) as \(k^*\), rather than \(\mathsf{sKey}[\mathsf{sID}^*]\). Since outputting 1 in game \(\mathbf{G}^{b}_{\mathbf{11}}\) guarantees \(\mathfrak{M}(\mathsf{sID}^*) = \varnothing\), \(\mathsf{role}[\mathsf{sID}^*] = \mathsf{responder}\), \(\mathsf{sID}^* = s_{\mathsf{resp}}\), \(\mathsf{peer}(\mathsf{sID}^*) = i^*\), and \(\mathsf{sID}^*\) is fresh, the \(K_0^*\) in game \(\mathbf{G}^{b}_{\mathbf{11}}\) is also \(k^*\) if it finally outputs 1. Thus, game \(\mathbf{G}^{b}_{\mathbf{12}}\) is only a conceptual change and

\[
\Pr\left[1 \leftarrow \mathbf{G}^{b}_{\mathbf{11}}\right] = \Pr\left[1 \leftarrow \mathbf{G}^{b}_{\mathbf{12}}\right]. \tag{104}
\]

**Game \(\mathbf{G}^{b}_{\mathbf{13}}\):** This game is the same as \(\mathbf{G}^{b}_{\mathbf{12}}\), except that in \(\mathsf{DER}_{\mathsf{resp}}(s_{\mathsf{resp}}, M)\) it direclty sets \(K_r := 0\). Similar to the above game hop, since outputting 1 in game \(\mathbf{G}^{b}_{\mathbf{12}}\) guarantees \(\mathfrak{M}(\mathsf{sID}^*) = \varnothing\), \(\mathsf{role}[\mathsf{sID}^*] = \mathsf{responder}\), \(\mathsf{sID}^* = s_{\mathsf{resp}}\), \(\mathsf{peer}(\mathsf{sID}^*) = i^*\), and \(\mathsf{sID}^*\) is fresh, the adversary \(\mathcal{A}\) never queries \(\textsf{REVEAL}\) with \(s_{\mathsf{resp}}\) to get the \(K_r\) if the game finally outputs 1, and thus \(\mathcal{A}\) cannot detect our change in game \(\mathbf{G}^{b}_{\mathbf{13}}\). Therefore, we have

\[
\Pr\left[1 \leftarrow \mathbf{G}^{b}_{\mathbf{12}}\right] = \Pr\left[1 \leftarrow \mathbf{G}^{b}_{\mathbf{13}}\right]. \tag{105}
\]

In game \(\mathbf{G}^{b}_{\mathbf{13}}\), \(K_0^*\) and \(K_1^*\) are both uniformly random values in \(\mathcal{K}\), and thus

\[
\Pr\left[1 \leftarrow \mathbf{G}^{0}_{\mathbf{13}}\right] = \Pr\left[1 \leftarrow \mathbf{G}^{1}_{\mathbf{13}}\right]. \tag{106}
\]

At this point, by combining Eq. (83) to Eq. (88), Eq. (91) to Eq. (94), Eq. (99) to Eq. (106), and folding adversaries \(\mathcal{B}_0\), \(\mathcal{B}_1\), \(\mathcal{B}'_0\), \(\mathcal{B}'_1\) into one adversary \(\mathcal{B}\), we obtain

\[
\begin{aligned}
\textbf{Case 4} \le{} & 2S^2N \cdot \gamma(\mathit{\Pi}_{\text{PKE}}.\mathsf{Enc}) + \frac{2SN(q_{\mathsf{R}} + q_{\mathsf{I}})}{\lvert\mathcal{M}\rvert} \\
& + 4SN(q_{\mathsf{G}} + 1) \cdot \delta_{\text{P}} + 8SN(q_{\mathsf{G}} + q_{\mathsf{H}} + q_{\mathsf{R}}) \cdot \mathrm{Adv}^{\text{OW-CPA}}_{\mathit{\Pi}_{\text{PKE}}}(\mathcal{B}).
\end{aligned}
\]

This completes the proof of Lemma 7. \(\Box\)

<!-- PDF page 102 -->

### A.5 Proof of Theorem 3

As mentioned before, the key point of this proof is to respectively establish the QROM versions of Lemma 4, Lemma 5, Lemma 6, and Lemma 7. Here, for brevity, we do not reproduce full proofs of these QROM versions. Instead, we first point out which game transitions used in the previous ROM proofs cannot directly lift to the QROM, and then give new analyses valid in the QROM. In the following, we first introduce necessary QROM tools, which will be used later.

**Definition 13 (Semi-Classical Oracle [6]).** For a subset \(S \subseteq \mathcal{X}\), the indicator function \(f_S\) from \(\mathcal{X}\) to \(\{0, 1\}\) equals 1 iff its input \(x \in S\). The semi-classical oracle, \(\mathcal{O}^{SC}_S\), is a quantum accessible oracle that performs the following two operations on its query state \(\sum_{x \in \mathcal{X}} \alpha_x \lvert x \rangle\):

1. Initialize a single qubit register \(\mathsf{L}\) with the state \(\lvert 0 \rangle_{\mathsf{L}}\).
2. Transform \(\sum_{x \in \mathcal{X}} \alpha_x \lvert x \rangle \lvert 0 \rangle_{\mathsf{L}}\) into \(\sum_{x \in \mathcal{X}} \alpha_x \lvert x \rangle \lvert f_S(x) \rangle_{\mathsf{L}}\) and then measure \(\mathsf{L}\).

During the execution of a quantum oracle algorithm \(\mathcal{A}^{\mathcal{O}^{SC}_S}\), let \(\mathsf{Find}\) be the classical event that the measurement of \(\mathcal{O}^{SC}_S\) (on \(\mathsf{L}\)) ever has outcome 1.

**Lemma 8.** Let \(S \subseteq \mathcal{X}\) be random. Let \(z\) be a random bitstring. (\(S, z\) may have arbitrary joint distribution \(\mathfrak{D}\).) Let \(\mathcal{A}\) be a quantum oracle algorithm with query times \(q\) (not necessarily unitary). Let

\[
\begin{aligned}
P_{\text{left}} &:= \Pr[b = 1 : b \leftarrow \mathcal{A}^{\varnothing}(z), (S, z) \leftarrow \mathfrak{D}], \\
P_{\text{right}} &:= \Pr[b = 1 \land \lnot\mathsf{Find} : b \leftarrow \mathcal{A}^{\mathcal{O}^{SC}_S}(z), (S, z) \leftarrow \mathfrak{D}].
\end{aligned}
\]

Here \(\varnothing\) denotes an oracle that does noting on the query register. Let \(P_{\text{find}} := \Pr[\mathsf{Find} : \mathcal{A}^{\mathcal{O}^{SC}_S}(z), (S, z) \leftarrow \mathfrak{D}]\). Then

\[
\lvert P_{\text{left}} - P_{\text{right}} \rvert \le \sqrt{(q + 1) \cdot P_{\text{find}}} \ \text{and} \ \left\lvert \sqrt{P_{\text{left}}} - \sqrt{P_{\text{right}}} \right\rvert \le \sqrt{(q + 1) \cdot P_{\text{find}}}.
\]

*Proof.* This is a direct corollary of [6, Theorem 1] by setting the function \(\mathsf{H}\) used by it as a constant zero function. \(\Box\)

**Lemma 9 (Search in Semi-Classical Oracle [6, Theorem 2]).** Let \(S \subseteq \mathcal{X}\) be random and \(z\) be a random bitstring. \((S, z)\) may have an arbitrary joint distribution \(\mathfrak{D}\). Let \(\mathcal{A}\) be any quantum oracle algorithm making at most \(q\) queries to a semi-classical oracle with domain \(\mathcal{X}\). Let \(\mathcal{B}\) be an algorithm that on input \(z\), chooses \(i \leftarrow_{\$} [q]\); runs \(\mathcal{A}^{\mathcal{O}^{SC}_{\varnothing}}(z)\) until (just before) the \(i\)-th query, measures the input register and outputs the measurement outcome \(x\). Then

\[
\Pr[\mathsf{Find} : \mathcal{A}^{\mathcal{O}^{SC}_S}(z), (S, z) \leftarrow \mathfrak{D}] \le 4q \cdot \Pr[x \in S : x \leftarrow \mathcal{B}(z), (S, z) \leftarrow \mathfrak{D}].
\]

**Lemma 10 (Generic quantum distinguishing with bounded probabilities [38, Lemma 2.9]).** Let \(\delta \in [0, 1]\) and \(\mathcal{M}\) be a finite set. Let \(N_1 : \mathcal{M} \to \{0, 1\}\) be a random function such that, for each \(m \in \mathcal{M}\), \(N_1(m) = 1\) with probability \(\delta_m\) (\(\delta_m \le \delta\)), and \(N_1(m) = 0\) with probability \(1 - \delta_m\). Let \(N_2 : \mathcal{M} \to \{0, 1\}\) be a constant function such that \(N_2(m) = 0\) for all \(m \in \mathcal{M}\). For any algorithm \(\mathcal{A}\) that makes at most \(q\) quantum queries, we have

\[
\left\lvert \Pr\left[b = 1 : b \leftarrow \mathcal{A}^{N_1}\right] - \Pr\left[b = 1 : b \leftarrow \mathcal{A}^{N_2}\right] \right\rvert \le 8(q + 1)^2 \cdot \delta.
\]

<!-- PDF page 103 -->

**Lemma 11.** Let \(\mathsf{H} \xleftarrow{\$} \mathrm{Fcs}[\{0, 1\}^{m_1 + m_2}, \{0, 1\}^n]\), \(\mathsf{G} \xleftarrow{\$} \mathrm{Fcs}[\{0, 1\}^{m_2}, \{0, 1\}^n\), and \(x \xleftarrow{\$} \{0, 1\}^{m_1}\). Consider a quantum oracle algorithm \(\mathcal{A}^{\mathsf{H}, \mathsf{H}(x, \cdot)}\) that makes at most \(q\) queries to its oracles. If \(x\) is independent from the \(\mathcal{A}\)'s view, we have

\[
\left\lvert \Pr\left[1 \leftarrow \mathcal{A}^{\mathsf{H}, \mathsf{H}(x, \cdot)}\right] - \Pr\left[1 \leftarrow \mathcal{A}^{\mathsf{H}, \mathsf{G}}\right] \right\rvert \le \frac{2q}{\sqrt{2^{m_1}}}.
\]

Now, we respectively establish the QROM versions of Lemma 4, Lemma 5, Lemma 6, and Lemma 7.

**Lemma 12 (QROM version of Lemma 4).** For Case 1, where the QROM adversary \(\mathcal{A}\) cannot obtain the internal state \(\mathsf{st}[\mathsf{sID}^*]\), we have \(\textbf{Case 1} \le 2S \cdot \gamma(\mathit{\Pi}_{\text{PKE}}.\mathsf{Enc}) + 4S^2N^2 \cdot \delta_{\text{P}} + 2S^2N^2 \cdot \delta_{\text{K}} + 8S^2N^2(q_{\mathsf{H}} + 1) \cdot \sqrt{\mathrm{Adv}^{\text{OW-CPA}}_{\mathit{\Pi}_{\text{KEM}}}(\mathcal{B}_{\text{K}})}\). Here \(\mathcal{B}_{\text{K}}\) has roughly the same running time as \(\mathcal{A}\).

*Proof.* The only game transition in the proof of Lemma 4 that cannot be directly lifted to the QROM is game \(\mathbf{G}^{b}_{\mathbf{5}}\) to game \(\mathbf{G}^{b}_{\mathbf{6}}\) (Eq. (29)). The reason is that event \(\mathsf{Bad}^{b}_{K^*}\) is not well-defined in the QROM. Here, we use the semi-classical oracle technique to re-prove the upper bound of \(\lvert\Pr[1 \leftarrow \mathbf{G}^{b}_{\mathbf{5}}] - \Pr[1 \leftarrow \mathbf{G}^{b}_{\mathbf{6}}]\rvert\). Denote \(S := \{(*, *, K^*, \cdots)\}\), and let \(\mathcal{O}^{SC}_S\) be a semi-classical oracle with respect to the set \(S\). Then, we introduce two new games:

**Game \(\mathbf{G}^{b}_{\mathbf{5a}}\):** This game is the same as \(\mathbf{G}^{b}_{\mathbf{5}}\), except that just before each query to \(\mathsf{H}\) during the running of \(\mathcal{A}\), the \(\mathcal{O}^{SC}_S\) is queried on their input registers.

**Game \(\mathbf{G}^{b}_{\mathbf{6a}}\):** This game is the same as \(\mathbf{G}^{b}_{\mathbf{6}}\), except that just before each query to \(\mathsf{H}\) during the running of \(\mathcal{A}\), the \(\mathcal{O}^{SC}_S\) is queried on their input registers.

Next, we design a new quantum oracle algorithm \(\mathcal{C}_b\) (\(b \in \{0, 1\}\)) with oracle access to \(O \in \{\varnothing, \mathcal{O}^{SC}_S\}\) and input

\[
\mathsf{input} := (i^*, j^*, s_{\mathsf{init}}, s_{\mathsf{resp}}, \mathsf{H}, m_{i^*}, m_{j^*}, \widetilde{M}, \widetilde{M'}, K_{\mathsf{init}}, K_{\mathsf{resp}}).
\]

Here \((i^*, j^*, s_{\mathsf{init}}, s_{\mathsf{resp}}, \mathsf{H})\) is generated in the same way as in game \(\mathbf{G}^{b}_{\mathbf{5}}\), the remaining \((m_{i^*}, m_{j^*}, \widetilde{M}, \widetilde{M'}, K_{\mathsf{init}}, K_{\mathsf{resp}})\) is generated by \(\mathsf{Session}(i^*, j^*)\), where \(K_{\mathsf{init}} = K_{\mathsf{resp}} = \mathsf{H}(m_{i^*}, m_{j^*}, K^*, i^*, j^*, \widetilde{M}, \widetilde{M'})\). The definition of \(\mathcal{C}^{O}_b(\mathsf{input})\) is given below.

- \(\mathcal{C}^{O}_b(\mathsf{input})\) runs game \(\mathbf{G}^{b}_{\mathbf{5}}\) by using its input and finally returns \(\mathbf{G}^{b}_{\mathbf{5}}\)'s output \(b'\). During the running, \(\mathcal{C}\) simulates the random oracle \(\mathsf{H}\) by using the function \(\mathsf{H}\) of its input, simulates the other (quantum-accessible) random oracles using \(2q\)-wise independent hash functions, and queries its oracle \(O\) on the input registers of \(\mathsf{H}\) just before processing each query to \(\mathsf{H}\).

Note that \(\mathcal{C}_b\) queries \(O\) at most \(q_{\mathsf{H}}\) times. Thus, for games \(\mathbf{G}^{b}_{\mathbf{5}}\) and \(\mathbf{G}^{b}_{\mathbf{5a}}\), we have

\[
\begin{aligned}
\Pr\left[1 \leftarrow \mathbf{G}^{b}_{\mathbf{5}}\right] &= \Pr\left[1 \leftarrow \mathcal{C}^{\varnothing}_b(\mathsf{input})\right], \\
\Pr\left[\lnot\mathsf{Find} \land 1 \leftarrow \mathbf{G}^{b}_{\mathbf{5a}}\right] &= \Pr\left[\lnot\mathsf{Find} \land 1 \leftarrow \mathcal{C}^{\mathcal{O}^{SC}_S}_b(\mathsf{input})\right].
\end{aligned}
\]

<!-- PDF page 104 -->

Let \(\mathsf{input}'\) be a new input the same as \(\mathsf{input}\), except that the tuple \((K_{\mathsf{init}}, K_{\mathsf{resp}})\) is replaced by \((K_{\mathsf{init}} := r^*, K_{\mathsf{resp}} := r^*)\), where \(r^*\) is a fresh uniformly random value in \(\mathcal{K}\). Since game \(\mathbf{G}^{b}_{\mathbf{6}}\) is the same as \(\mathbf{G}^{b}_{\mathbf{5}}\) except it directly sets \(K_{\mathsf{resp}} = K_{\mathsf{init}} := r^*\), we have

\[
\begin{aligned}
\Pr\left[1 \leftarrow \mathbf{G}^{b}_{\mathbf{6}}\right] &= \Pr\left[1 \leftarrow \mathcal{C}^{\varnothing}_b(\mathsf{input}')\right], \\
\Pr\left[\lnot\mathsf{Find} \land 1 \leftarrow \mathbf{G}^{b}_{\mathbf{6a}}\right] &= \Pr\left[\lnot\mathsf{Find} \land 1 \leftarrow \mathcal{C}^{\mathcal{O}^{SC}_S}_b(\mathsf{input}')\right].
\end{aligned}
\]

By applying Lemma 8, we obtain

\[
\begin{aligned}
\left\lvert \Pr\left[1 \leftarrow \mathbf{G}^{b}_{\mathbf{5}}\right] - \Pr\left[\lnot\mathsf{Find} \land 1 \leftarrow \mathbf{G}^{b}_{\mathbf{5a}}\right] \right\rvert &\le \sqrt{(q_{\mathsf{H}} + 1) \cdot \Pr\left[\mathsf{Find} : \mathcal{C}^{\mathcal{O}^{SC}_S}_b(\mathsf{input})\right]}, \\
\left\lvert \Pr\left[1 \leftarrow \mathbf{G}^{b}_{\mathbf{6}}\right] - \Pr\left[\lnot\mathsf{Find} \land 1 \leftarrow \mathbf{G}^{b}_{\mathbf{6a}}\right] \right\rvert &\le \sqrt{(q_{\mathsf{H}} + 1) \cdot \Pr\left[\mathsf{Find} : \mathcal{C}^{\mathcal{O}^{SC}_S}_b(\mathsf{input}')\right]}.
\end{aligned}
\]

On the condition that \(\mathsf{Find}\) does not occur, i.e., the projective measurement performed by \(\mathcal{O}^{SC}_S\) always yields the result 0, \(\mathsf{H}(x)\) for any \(x\) of the form \((*, *, K^*, \cdots)\) is uniformly random in the adversary \(\mathcal{A}\)'s view. This means that

\[
\begin{aligned}
\Pr\left[\lnot\mathsf{Find} \land 1 \leftarrow \mathbf{G}^{b}_{\mathbf{5a}}\right] &= \Pr\left[\lnot\mathsf{Find} \land 1 \leftarrow \mathbf{G}^{b}_{\mathbf{6a}}\right], \\
\Pr\left[\mathsf{Find} : \mathcal{C}^{\mathcal{O}^{SC}_S}_b(\mathsf{input})\right] &= \Pr\left[\mathsf{Find} : \mathcal{C}^{\mathcal{O}^{SC}_S}_b(\mathsf{input}')\right].
\end{aligned}
\]

By using Lemma 9, we can upper bound the probability of \(\mathsf{Find}\) during the running of \(\mathcal{C}^{\mathcal{O}^{SC}_S}_b(\mathsf{input}')\) using the success probability of the following quantum algorithm \(\mathcal{B}_b\) (\(b \in \{0, 1\}\)).

- The input of \(\mathcal{B}_b\) is \((\widetilde{pk}^*, \widetilde{c}^*)\), where \(\widetilde{pk}^*\) is the public key and \(\widetilde{c}^*\) is the challenge ciphertext.
- \(\mathcal{B}_b\) runs \(\mathcal{C}^{\varnothing}_b(\mathsf{input}')\), simulates \(\mathsf{H}\) by using the \(2q\)-wise independent hash functions and replaces the \((\widetilde{pk}^*, \widetilde{c}^*)\) of \(\mathsf{input}'\) by its own input.
- \(\mathcal{B}_b\) samples \(i \leftarrow \{1, \ldots, q_{\mathsf{H}}\}\), measures the \(i\)-th quantum query to \(\mathsf{H}\). Denote the measurement outcome as \((*, *, K, \cdots)\), then \(\mathcal{B}_b\) returns \(K\) as its final output.

Note that \(\mathcal{B}_b\) is actually a OW-CPA adversary against \(\mathit{\Pi}_{\text{KEM}}\), and the running time of \(\mathcal{B}_b\) is roughly the same as those of \(\mathcal{A}\). Therefore, we have

\[
\Pr\left[\mathsf{Find} : \mathcal{C}^{\mathcal{O}^{SC}_S}_b(\mathsf{input}')\right] \le 4q_{\mathsf{H}} \cdot \mathrm{Adv}^{\text{OW-CPA}}_{\mathit{\Pi}_{\text{KEM}}}(\mathcal{B}_b).
\]

Finally, by combining the above equations, we obtain

\[
\left\lvert \Pr\left[1 \leftarrow \mathbf{G}^{b}_{\mathbf{5}}\right] - \Pr\left[1 \leftarrow \mathbf{G}^{b}_{\mathbf{6}}\right] \right\rvert \le 4(q_{\mathsf{H}} + 1) \cdot \sqrt{\mathrm{Adv}^{\text{OW-CPA}}_{\mathit{\Pi}_{\text{KEM}}}(\mathcal{B}_b)}.
\]

By using the above equation in place of Eq. (29) and Eq. (30), and following the subsequent proof of Lemma 4, we can complete the proof of Lemma 12. \(\Box\)

.

<!-- PDF page 105 -->

**Lemma 13 (QROM version of Lemma 5).** For Case 2, where the QROM adversary \(\mathcal{A}\) cannot obtain the long-term secret key of the initiator for \(\mathsf{sID}^*\), we have

\[
\begin{aligned}
\textbf{Case 2} \le{} & 2S \cdot \gamma(\mathit{\Pi}_{\text{PKE}}.\mathsf{Enc}) + 2S^3N^2 \cdot \gamma(\mathit{\Pi}_{\text{KEM}}.\mathsf{KeyGen}) \\
& + 2S^3N^2 \cdot \gamma(\mathit{\Pi}_{\text{KEM}}.\mathsf{Encap}) + 2S^2N^2 \cdot \delta_{\text{K}} + 32S^2N^2(q_{\mathsf{G}} + 2)^2 \cdot \delta_{\text{P}} \\
& + \frac{4S^2N^2(q_{\mathsf{R}} + q_{\mathsf{I}})}{\sqrt{\lvert\mathcal{M}\rvert}} + 8S^2N^2(q_{\mathsf{G}} + q_{\mathsf{H}} + 1) \cdot \sqrt{\mathrm{Adv}^{\text{OW-CPA}}_{\mathit{\Pi}_{\text{PKE}}}(\mathcal{B})}.
\end{aligned}
\]

Here \(\mathcal{B}\) has roughly the same running time as \(\mathcal{A}\).

*Proof.* Four equations in the proof of Lemma 5 cannot be directly lifted to QROM: Eq. (40), Eq. (46), Eq. (54), and Eq. (55). For Eq. (40), we cannot claim that the adversary \(\mathcal{A}\) never queies \(\mathsf{H}_{\mathsf{resp}}\) and \(\mathsf{H}_{\mathsf{init}}\) on some particular input, as \(\mathcal{A}\) has quantum access to these oracles. For Eq. (46), since \(\mathcal{B}_b\) has quantum access to \(\mathsf{G}\) or \(\mathsf{G}_{\text{good}}\) in the QROM, \(\mathcal{C}_b\) also has quantum-access to \(\mathsf{N}_1\) or \(\mathsf{N}_2\), and thus the inequality \((a)\) no longer holds. Since Eq. (54) has the same analysis as Eq. (46), it also fails to hold in the QROM. For Eq. (55), the event \(\mathsf{Bad}^{b}_{m_{i^*}}\) is not well-defined in the QROM. Here, we employ the following approach to lift Eq. (40), Eq. (46), Eq. (54), and Eq. (55) to the QROM.

- For Eq. (40), in the QROM, we can directly use Lemma 11 to derive a looser bound as \(2(q_{\mathsf{R}} + q_{\mathsf{I}})/\sqrt{\lvert\mathcal{M}\rvert}\).
- For Eq. (46) and Eq. (54), in the QROM, the inequality \((a)\) can be derived using Lemma 10, yielding a looser bound as \(8(q_{\mathsf{G}} + 1)^2 \cdot \max_{m \in \mathcal{M}} \delta(pk_{i^*}, sk_{i^*}, m)\).
- For Eq. (55), in the QROM, by using the the semi-classical oracle technique and a derivation very similar to that in the proof of Lemma 12, we can obtain

  \[
  \left\lvert \Pr\left[1 \leftarrow \mathbf{G}^{b}_{\mathbf{12}}\right] - \Pr\left[1 \leftarrow \mathbf{G}^{b}_{\mathbf{13}}\right] \right\rvert \le 4(q_{\mathsf{G}} + q_{\mathsf{H}} + 1) \cdot \sqrt{\mathrm{Adv}^{\text{OW-CPA}}_{\mathit{\Pi}_{\text{PKE}}}(\mathcal{B}_b)}.
  \]

By following the proof strategy of Lemma 5 and using the above new bounds instead, we can complete the proof of Lemma 13. \(\Box\)

**Lemma 14 (QROM version of Lemma 6).** For Case 3, where \(\mathfrak{M}(\mathsf{sID}^*) = \varnothing\), \(\mathsf{role}[\mathsf{sID}^*] = \mathsf{initiator}\), and the adversary \(\mathcal{A}\) has quantum access to its random oracles, we have

\[
\begin{aligned}
\textbf{Case 3} \le{} & 2S^2N \cdot \gamma(\mathit{\Pi}_{\text{KEM}}.\mathsf{KeyGen}) + \frac{2SN(q_{\mathsf{R}} + q_{\mathsf{I}})}{\sqrt{\lvert\mathcal{M}\rvert}} \\
& + 6SN\sqrt{(q_{\mathsf{I}} + q_{\mathsf{H}} + 1) \cdot \delta_{\text{P}}} + 32SN(q_{\mathsf{G}} + 1)^2 \cdot \delta_{\text{P}} \\
& + 22SN(q_{\mathsf{I}} + q_{\mathsf{H}} + q_{\mathsf{G}} + 1)^{1.5} \cdot \sqrt{\mathrm{Adv}^{\text{OW-CPA}}_{\mathit{\Pi}_{\text{PKE}}}(\mathcal{B}^*_b)}.
\end{aligned}
\]

Here \(\mathcal{B}\) has roughly the same running time as \(\mathcal{A}\).

*Proof.* Four parts in the proof of Lemma 6 cannot be directly lifted to the QROM: Eq. (63), Eq. (64), Eq. (69), and the game transition from \(\mathbf{G}^{b}_{\mathbf{9}}\) to \(\mathbf{G}^{b}_{\mathbf{11}}\). For Eq. (63), Eq. (64) and Eq. (69), we follow the approach used in the proof of Lemma

<!-- PDF page 106 -->

13 to derive a looser bound \(2(q_{\mathsf{R}} + q_{\mathsf{I}})/\sqrt{\lvert\mathcal{M}\rvert} + 8(q_{\mathsf{G}} + 1)^2 \cdot \delta_{\text{P}}\). Regarding the game transition from \(\mathbf{G}^{b}_{\mathbf{9}}\) to \(\mathbf{G}^{b}_{\mathbf{11}}\), its analysis in the QROM is more involved; nevertheless, we are still able to establish an upper bound using the semi-classical oracle technique. Denote

\[
S := \{(*, *, m_{j^*}, \cdots)\} \cup \{m^*_j\} \cup \{m : m \ne m_{j^*} \land \mathit{\Pi}_{\text{PKE}}.\mathsf{Enc}(pk_{j^*}, m; \mathsf{G}(m)) = c_{j^*}\}, \tag{107}
\]

and let \(\mathcal{O}^{SC}_S\) be a semi-classical oracle with respect to the set \(S\). Then, we introduce two new games:

**Game \(\mathbf{G}^{b}_{\mathbf{9a}}\):** This game is the same as \(\mathbf{G}^{b}_{\mathbf{9}}\), except that just before each query to \(\mathsf{H}_{\mathsf{init}}\) and \(\mathsf{H}\) during the running of \(\mathcal{A}\), the \(\mathcal{O}^{SC}_S\) is queried on their input registers.

**Game \(\mathbf{G}^{b}_{\mathbf{10a}}\):** This game is the same as \(\mathbf{G}^{b}_{\mathbf{10}}\), except that just before each query to \(\mathsf{H}_{\mathsf{init}}\) and \(\mathsf{H}\) during the running of \(\mathcal{A}\), the \(\mathcal{O}^{SC}_S\) is queried on their input registers.

Next, we design a new quantum oracle algorithm \(\mathcal{C}_b\) (\(b \in \{0, 1\}\)) with oracle access to \(O \in \{\varnothing, \mathcal{O}^{SC}_S\}\) and input

\[
\mathsf{input} := (j^*, s_{\mathsf{init}}, \mathsf{G}, m_{j^*}, \widetilde{pk}^*, \widetilde{sk}^*, c_{j^*}).
\]

Here \((j^*, s_{\mathsf{init}}, \mathsf{G})\) is generated in the same way as in game \(\mathbf{G}^{b}_{\mathbf{9}}\), \((m_{j^*}, \widetilde{pk}^*, \widetilde{sk}^*, c_{j^*})\) is generated by \(\mathsf{Challenge}(s_{\mathsf{init}}, j^*)\), where \(c_{j^*} := \mathit{\Pi}_{\text{PKE}}.\mathsf{Enc}(pk_{j^*}, m_{j^*}; \mathsf{G}(m_{j^*}))\). The definition of \(\mathcal{C}^{O}_b(\mathsf{input})\) is given below.

- \(\mathcal{C}^{O}_b(\mathsf{input})\) runs game \(\mathbf{G}^{b}_{\mathbf{9}}\) by using its input and finally returns \(\mathbf{G}^{b}_{\mathbf{9}}\)'s output \(b'\). During the running, \(\mathcal{C}\) simulates the random oracle \(\mathsf{G}\) by using the function \(\mathsf{G}\) of its input, simulates the other (quantum-accessible) random oracles using \(2q\)-wise independent hash functions, and queries its oracle \(O\) on the input registers of \(\mathsf{H}_{\mathsf{init}}\) (resp. \(\mathsf{H}\)) just before processing each query to \(\mathsf{H}_{\mathsf{init}}\) (resp. \(\mathsf{H}\)).

Notice that \(\mathcal{C}_b\) queries \(O\) at most \(q_{\mathsf{I}} + q_{\mathsf{H}}\) times. Thus, for games \(\mathbf{G}^{b}_{\mathbf{9}}\) and \(\mathbf{G}^{b}_{\mathbf{9a}}\),

\[
\begin{aligned}
\Pr\left[1 \leftarrow \mathbf{G}^{b}_{\mathbf{9}}\right] &= \Pr\left[1 \leftarrow \mathcal{C}^{\varnothing}_b(\mathsf{input})\right], \\
\Pr\left[\lnot\mathsf{Find}_S \land 1 \leftarrow \mathbf{G}^{b}_{\mathbf{9a}}\right] &= \Pr\left[\lnot\mathsf{Find}_S \land 1 \leftarrow \mathcal{C}^{\mathcal{O}^{SC}_S}_b(\mathsf{input})\right].
\end{aligned}
\]

Here \(\mathsf{Find}_S\) denotes the event that the measurement of \(\mathcal{O}^{SC}_S\) ever has outcome 1. Let \(\mathcal{D}_b\) (\(b \in \{0, 1\}\)) be a new quantum oracle algorithm the same as \(\mathcal{C}_b\), except that its runs game \(\mathbf{G}^{b}_{\mathbf{10}}\). Now we have

\[
\begin{aligned}
\Pr\left[1 \leftarrow \mathbf{G}^{b}_{\mathbf{10}}\right] &= \Pr\left[1 \leftarrow \mathcal{D}^{\varnothing}_b(\mathsf{input}')\right], \\
\Pr\left[\lnot\mathsf{Find}_S \land 1 \leftarrow \mathbf{G}^{b}_{\mathbf{10a}}\right] &= \Pr\left[\lnot\mathsf{Find}_S \land 1 \leftarrow \mathcal{D}^{\mathcal{O}^{SC}_S}_b(\mathsf{input}')\right].
\end{aligned}
\]

By applying Lemma 8, we obtain

\[
\begin{aligned}
& \left\lvert \Pr\left[1 \leftarrow \mathbf{G}^{b}_{\mathbf{9}}\right] - \Pr\left[\lnot\mathsf{Find}_S \land 1 \leftarrow \mathbf{G}^{b}_{\mathbf{9a}}\right] \right\rvert \\
& \le \sqrt{(q_{\mathsf{I}} + q_{\mathsf{H}} + 1) \cdot \Pr\left[\mathsf{Find}_S : \mathcal{C}^{\mathcal{O}^{SC}_S}_b(\mathsf{input})\right]} \\
& \overset{(a)}{=} \sqrt{(q_{\mathsf{I}} + q_{\mathsf{H}} + 1) \cdot \Pr\left[\mathsf{Find}_S : \mathbf{G}_{\mathbf{9a}}\right]},
\end{aligned} \tag{108}
\]

<!-- PDF page 107 -->

and

\[
\begin{aligned}
& \left\lvert \Pr\left[1 \leftarrow \mathbf{G}^{b}_{\mathbf{10}}\right] - \Pr\left[\lnot\mathsf{Find}_S \land 1 \leftarrow \mathbf{G}^{b}_{\mathbf{10a}}\right] \right\rvert \\
& \le \sqrt{(q_{\mathsf{I}} + q_{\mathsf{H}} + 1) \cdot \Pr\left[\mathsf{Find}_S : \mathcal{D}^{\mathcal{O}^{SC}_S}_b(\mathsf{input})\right]} \\
& \overset{(b)}{=} \sqrt{(q_{\mathsf{I}} + q_{\mathsf{H}} + 1) \cdot \Pr\left[\mathsf{Find}_S : \mathbf{G}_{\mathbf{10a}}\right]}.
\end{aligned} \tag{109}
\]

Here \((a)\) and \((b)\) follows from the definitions of \(\mathcal{C}_b\) and \(\mathcal{D}_b\).

Recall that \(\mathsf{Error}\) denotes the event that just after the query \(\mathsf{DER}_{\mathsf{init}}(s_{\mathsf{init}}, M')\) finishes the assignment \((\mathsf{sent}(s_{\mathsf{init}}), \mathsf{rece}(s_{\mathsf{init}})) := (\widetilde{M}, M')\), there exists a session \(\mathsf{sID} \ne s_{\mathsf{init}}\) for which \(\mathsf{sID}\) and \(s_{\mathsf{init}}\) constitute a matching session pair. Now, for the probability \(\Pr[\lnot\mathsf{Find}_S \land 1 \leftarrow \mathbf{G}^{b}_{\mathbf{9a}}]\), we can compute

\[
\begin{aligned}
\Pr\left[\lnot\mathsf{Find}_S \land 1 \leftarrow \mathbf{G}^{b}_{\mathbf{9a}}\right] &\overset{(a)}{=} \Pr\left[\lnot\mathsf{Find}_S \land \lnot\mathsf{Error} \land 1 \leftarrow \mathbf{G}^{b}_{\mathbf{9a}}\right] \\
&\overset{(b)}{=} \Pr\left[\lnot\mathsf{Find}_S \land \lnot\mathsf{Error} \land 1 \leftarrow \mathbf{G}^{b}_{\mathbf{10a}}\right].
\end{aligned} \tag{110}
\]

Here, \((a)\) holds because the event that the game outputs 1 guarantees \(\mathfrak{M}(\mathsf{sID}^*) = \varnothing\) and \(\mathsf{sID}^* = s_{\mathsf{init}}\), which implies that the event \(\mathsf{Error}\) does not occur. The analysis for establishing \((b)\) is similar to that for Eq. (72). Specifically, conditioned on \(\lnot\mathsf{Find}_S \land \lnot\mathsf{Error}\) occurring, the key \(k'\) finally output by \(\mathsf{DER}_{\mathsf{init}}(s_{\mathsf{init}}, M')\) in \(\mathbf{G}^{b}_{\mathbf{9a}}\) is uniformly random from the adversary \(\mathcal{A}\)'s view. As a result, \(\mathcal{A}\) cannot detect our game transition from \(\mathbf{G}^{b}_{\mathbf{9a}}\) to \(\mathbf{G}^{b}_{\mathbf{10a}}\). For the probability \(\Pr[\mathsf{Find}_S : \mathbf{G}^{b}_{\mathbf{9a}}]\), we can compute

\[
\begin{aligned}
\Pr\left[\mathsf{Find}_S : \mathbf{G}^{b}_{\mathbf{9a}}\right] &= 1 - \Pr\left[\lnot\mathsf{Find}_S : \mathbf{G}^{b}_{\mathbf{9a}}\right] \\
&= 1 - \Pr\left[\lnot\mathsf{Find}_S \land \mathsf{Error} : \mathbf{G}^{b}_{\mathbf{9a}}\right] - \Pr\left[\lnot\mathsf{Find}_S \land \lnot\mathsf{Error} : \mathbf{G}^{b}_{\mathbf{9a}}\right] \\
&\overset{(a)}{=} 1 - \Pr\left[\lnot\mathsf{Find}_S \land \mathsf{Error} : \mathbf{G}^{b}_{\mathbf{10a}}\right] - \Pr\left[\lnot\mathsf{Find}_S \land \lnot\mathsf{Error} : \mathbf{G}^{b}_{\mathbf{9a}}\right] \\
&\overset{(b)}{=} 1 - \Pr\left[\lnot\mathsf{Find}_S \land \mathsf{Error} : \mathbf{G}^{b}_{\mathbf{10a}}\right] - \Pr\left[\lnot\mathsf{Find}_S \land \lnot\mathsf{Error} : \mathbf{G}^{b}_{\mathbf{10a}}\right] \\
&= 1 - \Pr\left[\lnot\mathsf{Find}_S : \mathbf{G}^{b}_{\mathbf{10a}}\right] \\
&= \Pr\left[\mathsf{Find}_S : \mathbf{G}^{b}_{\mathbf{10a}}\right].
\end{aligned} \tag{111}
\]

Here, \((a)\) holds because conditioned on \(\mathsf{Error}\) occurring, games \(\mathbf{G}^{b}_{\mathbf{9a}}\) and \(\mathbf{G}^{b}_{\mathbf{10a}}\) are equivalent. The analysis for establishing \((b)\) is similar to that for establishing \((b)\) in Eq. (110), that is, conditioned on \(\lnot\mathsf{Find}_S \land \lnot\mathsf{Error}\) occurring, games \(\mathbf{G}^{b}_{\mathbf{9a}}\) and \(\mathbf{G}^{b}_{\mathbf{10a}}\) are also equivalent.

To further compute the probability \(\Pr[\mathsf{Find}_S : \mathbf{G}^{b}_{\mathbf{10a}}]\), we first define a new set

\[
S' := \{(*, *, m_{j^*}, \cdots)\} \cup \{m^*_j\}, \tag{112}
\]

a new event

\[
\mathsf{Coll}_{m^*_j} : \text{There exists a } m \ne m_{j^*} \text{ such that } \mathit{\Pi}_{\text{PKE}}.\mathsf{Enc}(pk_{j^*}, m; \mathsf{G}(m)) = c_{j^*},
\]

and a new game as:

<!-- PDF page 108 -->

**Game \(\mathbf{G}^{b}_{\mathbf{10b}}\):** This game is the same as \(\mathbf{G}^{b}_{\mathbf{10a}}\), except that the semi-classical Oracle \(\mathcal{O}^{SC}_S\) is replaced by \(\mathcal{O}^{SC}_{S'}\). That is, just before each query to \(\mathsf{H}_{\mathsf{init}}\) and \(\mathsf{H}\) during the running of \(\mathcal{A}\), the \(\mathcal{O}^{SC}_{S'}\) is queried on their input registers.

Obviously, if \(\mathsf{Coll}_{m^*_j}\) does not occur, \(\{m : m \ne m_{j^*} \land \mathit{\Pi}_{\text{PKE}}.\mathsf{Enc}(pk_{j^*}, m; \mathsf{G}(m)) = c_{j^*}\}\) is an empty set and thus \(S\) (Eq. (107)) and \(S'\) (Eq. (112)) are identical. Therefore, we have

\[
\left\lvert \Pr\left[\mathsf{Find}_S : \mathbf{G}^{b}_{\mathbf{10a}}\right] - \Pr\left[\mathsf{Find}_{S'} : \mathbf{G}^{b}_{\mathbf{10b}}\right] \right\rvert \overset{(a)}{\le} \Pr\left[\mathsf{Coll}_{m^*_j} : \mathbf{G}^{b}_{\mathbf{10b}}\right] \overset{(b)}{\le} 2 \cdot \delta_{\text{P}}. \tag{113}
\]

Here, \(\mathsf{Find}_{S'}\) denotes the event that the measurement of \(\mathcal{O}^{SC}_{S'}\) ever has outcome 1, \((a)\) uses the difference lemma, and \((b)\) relies on Corollary 1. Note that even though the random oracles in games \(\mathbf{G}^{b}_{\mathbf{10a}}\) and \(\mathbf{G}^{b}_{\mathbf{11a}}\) support quantum queries, the event \(\mathsf{Coll}_{m^*_j}\) is defined independently of the random oracle queries made by the adversary. We hence can directly apply the difference lemma to derive \((a)\). At this point, by combining Eq. (108) to Eq. (111) and Eq. (113), we have

\[
\begin{aligned}
& \left\lvert \Pr\left[1 \leftarrow \mathbf{G}^{b}_{\mathbf{9}}\right] - \Pr\left[1 \leftarrow \mathbf{G}^{b}_{\mathbf{10}}\right] \right\rvert \\
& \le 2\sqrt{(q_{\mathsf{I}} + q_{\mathsf{H}} + 1) \cdot \left(\Pr\left[\mathsf{Find}_{S'} : \mathbf{G}^{b}_{\mathbf{10b}}\right] + 2 \cdot \delta_{\text{P}}\right)}.
\end{aligned} \tag{114}
\]

Next, we consider the game transition from \(\mathbf{G}^{b}_{\mathbf{10}}\) to \(\mathbf{G}^{b}_{\mathbf{11}}\). Recall that game \(\mathbf{G}^{b}_{\mathbf{11}}\) is identical to \(\mathbf{G}^{b}_{\mathbf{10}}\), except that the \(c_{j^*}\) generated by \(\mathsf{Challenge}(s_{\mathsf{init}}, j^*)\) is replaced by \(\mathit{\Pi}_{\text{PKE}}.\mathsf{Enc}(pk_{j^*}, m_{j^*}; r^*)\), where \(r^*\) is fresh uniformly random value of \(\mathcal{R}\). This transition aims to convert \(c_{j^*}\) into a valid challenge ciphertext of scheme \(\mathit{\Pi}_{\text{PKE}}\), which further ensures key indistinguishability based on the OW-CPA security of \(\mathit{\Pi}_{\text{PKE}}\). Note that games \(\mathbf{G}^{b}_{\mathbf{10}}\) and \(\mathbf{G}^{b}_{\mathbf{11}}\) are equivalent if the adversary \(\mathcal{A}\)'s view is independent of \(\mathsf{G}(m_{j^*})\). Hence, using an approach similar to that used in the proof of Lemma 12, we can construct a OW-CPA adversay \(\mathcal{B}_b\) (\(b \in \{0, 1\}\)) such that \(\mathcal{B}_b\) has roughly the same running time as \(\mathcal{A}\) and

\[
\begin{aligned}
& \left\lvert \Pr\left[1 \leftarrow \mathbf{G}^{b}_{\mathbf{10}}\right] - \Pr\left[1 \leftarrow \mathbf{G}^{b}_{\mathbf{11}}\right] \right\rvert \\
& \le 4(q_{\mathsf{H}} + q_{\mathsf{G}} + 1) \cdot \sqrt{\mathrm{Adv}^{\text{OW-CPA}}_{\mathit{\Pi}_{\text{PKE}}}(\mathcal{B}_b)}.
\end{aligned} \tag{115}
\]

In addition to analyzing \(\lvert\Pr[1 \leftarrow \mathbf{G}^{b}_{\mathbf{10}}] - \Pr[1 \leftarrow \mathbf{G}^{b}_{\mathbf{11}}]\rvert\), we also need to analyze \(\Pr[\mathsf{Find}_{S'} : \mathbf{G}^{b}_{\mathbf{10b}}]\), as it appears in the upper bound of Eq. (114). We first define the following three games:

**Game \(\mathbf{G}^{b}_{\mathbf{10c}}\):** This game is the same as \(\mathbf{G}^{b}_{\mathbf{10b}}\), except that just before each query to \(\mathsf{G}\) during the running of \(\mathcal{A}\), the \(\mathcal{O}^{SC}_{S'}\) is queried on their input registers.

**Game \(\mathbf{G}^{b}_{\mathbf{10d}}\):** This game is the same as \(\mathbf{G}^{b}_{\mathbf{10c}}\), except that in \(\mathsf{Challenge}(s_{\mathsf{init}}, j^*)\) it replaces \(\mathsf{G}(m_{j^*})\) by \(r^*\), a fresh uniformly random value in \(\mathcal{R}\)

**Game \(\mathbf{G}^{b}_{\mathbf{10e}}\):** This game is the same as \(\mathbf{G}^{b}_{\mathbf{10d}}\), except that it no longer queries \(\mathcal{O}^{SC}_{S'}\) just before each query to \(\mathsf{G}\).

<!-- PDF page 109 -->

It is easy to see that games \(\mathbf{G}^{b}_{\mathbf{10b}}\) and \(\mathbf{G}^{b}_{\mathbf{10e}}\) differ in exactly one point: the \(c_{j^*}\) produced by \(\mathsf{Challenge}(s_{\mathsf{init}}, j^*)\) equals \(\mathit{\Pi}_{\text{PKE}}.\mathsf{Enc}(pk_{j^*}, m_{j^*}; \mathsf{G}(m_{j^*}))\) in \(\mathbf{G}^{b}_{\mathbf{10b}}\), while the corresponding \(c_{j^*}\) is \(\mathit{\Pi}_{\text{PKE}}.\mathsf{Enc}(pk_{j^*}, m_{j^*}; r^*)\) in \(\mathbf{G}^{b}_{\mathbf{10e}}\). Hence, although we introduce the semi-classical oracle in both games \(\mathbf{G}^{b}_{\mathbf{10b}}\) and \(\mathbf{G}^{b}_{\mathbf{10e}}\)<sup>12</sup>, these two games possess properties similar to those of games \(\mathbf{G}^{b}_{\mathbf{10}}\) and \(\mathbf{G}^{b}_{\mathbf{11}}\). Concretely, games \(\mathbf{G}^{b}_{\mathbf{10b}}\) and \(\mathbf{G}^{b}_{\mathbf{10e}}\) are also equivalent if the adversary \(\mathcal{A}\)'s view is independent of \(\mathsf{G}(m_{j^*})\). Define \(\mathsf{Find}^{\mathsf{G}}_{S'}\) as the event that the measurement of \(\mathcal{O}^{SC}_{S'}\) performed before \(\mathsf{G}\) queries ever has outcome 1. Then, based on games \(\mathbf{G}^{b}_{\mathbf{10c}}\) and \(\mathbf{G}^{b}_{\mathbf{10d}}\) given above, and using an approach similar to that used in the proof of Lemma 12,

\[
\begin{aligned}
& \left\lvert \sqrt{\Pr\left[\mathsf{Find}_{S'} : \mathbf{G}^{b}_{\mathbf{10b}}\right]} - \sqrt{\Pr\left[\lnot\mathsf{Find}^{\mathsf{G}}_{S'} \land \mathsf{Find}_{S'} : \mathbf{G}^{b}_{\mathbf{10c}}\right]} \right\rvert \\
& \le \sqrt{(q_{\mathsf{H}} + q_{\mathsf{G}} + 1) \cdot \Pr\left[\mathsf{Find}^{\mathsf{G}}_{S'} : \mathbf{G}^{b}_{\mathbf{10c}}\right]}, \\
& \left\lvert \sqrt{\Pr\left[\mathsf{Find}_{S'} : \mathbf{G}^{b}_{\mathbf{10e}}\right]} - \sqrt{\Pr\left[\lnot\mathsf{Find}^{\mathsf{G}}_{S'} \land \mathsf{Find}_{S'} : \mathbf{G}^{b}_{\mathbf{10d}}\right]} \right\rvert \\
& \le \sqrt{(q_{\mathsf{H}} + q_{\mathsf{G}} + 1) \cdot \Pr\left[\mathsf{Find}^{\mathsf{G}}_{S'} : \mathbf{G}^{b}_{\mathbf{10d}}\right]},
\end{aligned}
\]

and

\[
\begin{aligned}
\Pr\left[\lnot\mathsf{Find}^{\mathsf{G}}_{S'} \land \mathsf{Find}_{S'} : \mathbf{G}^{b}_{\mathbf{10c}}\right] &= \Pr\left[\lnot\mathsf{Find}^{\mathsf{G}}_{S'} \land \mathsf{Find}_{S'} : \mathbf{G}^{b}_{\mathbf{10d}}\right], \\
\Pr\left[\mathsf{Find}^{\mathsf{G}}_{S'} : \mathbf{G}^{b}_{\mathbf{10c}}\right] &= \Pr\left[\mathsf{Find}^{\mathsf{G}}_{S'} : \mathbf{G}^{b}_{\mathbf{10d}}\right].
\end{aligned}
\]

In essence, we apply Lemma 8 in a nested fashion. However, in order to avoid nested square roots, we actually use an inequality of the form "\(\lvert\sqrt{P_{\text{left}}} - \sqrt{P_{\text{right}}}\rvert \le \sqrt{(q + 1) \cdot P_{\text{find}}}\)" guaranteed by Lemma 8. Combining the above equations, we have

\[
\begin{aligned}
& \left\lvert \sqrt{\Pr\left[\mathsf{Find}_{S'} : \mathbf{G}^{b}_{\mathbf{10b}}\right]} - \sqrt{\Pr\left[\mathsf{Find}_{S'} : \mathbf{G}^{b}_{\mathbf{10e}}\right]} \right\rvert \\
& \le 2\sqrt{(q_{\mathsf{H}} + q_{\mathsf{G}} + 1) \cdot \Pr\left[\mathsf{Find}^{\mathsf{G}}_{S'} : \mathbf{G}^{b}_{\mathbf{10d}}\right]}.
\end{aligned} \tag{116}
\]

For \(\Pr[\mathsf{Find}_{S'} : \mathbf{G}^{b}_{\mathbf{10e}}]\), by using Lemma 9, we can construct a OW-CPA adversay \(\mathcal{B}'_b\) (\(b \in \{0, 1\}\)) such that \(\mathcal{B}'_b\) has roughly the same running time as \(\mathcal{A}\) and

\[
\Pr\left[\mathsf{Find}_{S'} : \mathbf{G}^{b}_{\mathbf{10e}}\right] \le 4(q_{\mathsf{I}} + q_{\mathsf{H}} + 1) \cdot \mathrm{Adv}^{\text{OW-CPA}}_{\mathit{\Pi}_{\text{PKE}}}(\mathcal{B}'_b). \tag{117}
\]

Define \(\mathsf{Find}^{\mathsf{G}, \mathsf{H}_{\mathsf{I}}, \mathsf{H}}_{S'}\) as the event that the measurement of \(\mathcal{O}^{SC}_{S'}\) performed before either \(\mathsf{G}\), \(\mathsf{H}_{\mathsf{init}}\), or \(\mathsf{H}\) queries ever has outcome 1, then we have

\[
\begin{aligned}
\Pr\left[\mathsf{Find}^{\mathsf{G}}_{S'} : \mathbf{G}^{b}_{\mathbf{10d}}\right] &\le \Pr\left[\mathsf{Find}^{\mathsf{G}, \mathsf{H}_{\mathsf{I}}, \mathsf{H}}_{S'} : \mathbf{G}^{b}_{\mathbf{10d}}\right] \\
&\overset{(a)}{\le} 4(q_{\mathsf{I}} + q_{\mathsf{H}} + q_{\mathsf{G}} + 1) \cdot \mathrm{Adv}^{\text{OW-CPA}}_{\mathit{\Pi}_{\text{PKE}}}(\mathcal{B}^{\diamond}_b).
\end{aligned} \tag{118}
\]

Here \((a)\) uses Lemma 9 again, and \(\mathcal{B}^{\diamond}_b\) (\(b \in \{0, 1\}\)) has roughly the same running time as \(\mathcal{A}\). Finally, by combining Eq. (114), Eq. (116), Eq. (117), Eq. (118), and

<sup>12</sup> In game \(\mathbf{G}^{b}_{\mathbf{10e}}\), we do not query \(\mathcal{O}^{SC}_{S'}\) before each query to \(\mathsf{G}\). However, we are still required to query \(\mathcal{O}^{SC}_{S'}\) just before every query to \(\mathsf{H}_{\mathsf{init}}\) and \(\mathsf{H}\).

<!-- PDF page 110 -->

folding \(\mathcal{B}'_b\) and \(\mathcal{B}^{\diamond}_b\) into one adversary \(\mathcal{B}^*_b\), we have

\[
\begin{aligned}
& \left\lvert \Pr\left[1 \leftarrow \mathbf{G}^{b}_{\mathbf{9}}\right] - \Pr\left[1 \leftarrow \mathbf{G}^{b}_{\mathbf{10}}\right] \right\rvert \\
& \le 3\sqrt{(q_{\mathsf{I}} + q_{\mathsf{H}} + 1) \cdot \delta_{\text{P}}} \\
& \quad + 18(q_{\mathsf{I}} + q_{\mathsf{H}} + q_{\mathsf{G}} + 1)^{1.5} \cdot \sqrt{\mathrm{Adv}^{\text{OW-CPA}}_{\mathit{\Pi}_{\text{PKE}}}(\mathcal{B}^*_b)}.
\end{aligned} \tag{119}
\]

At this point, we have successfully lifted the game transition from \(\mathbf{G}^{b}_{\mathbf{9}}\) to \(\mathbf{G}^{b}_{\mathbf{11}}\) to the QROM, i.e., the above Eq. (115) and Eq. (119). Then, following the remaining proof strategy of Lemma 6, we can complete the proof of Lemma 14. \(\Box\)

**Lemma 15 (QROM version of Lemma 7).** For Case 4, where \(\mathfrak{M}(\mathsf{sID}^*) = \varnothing\), \(\mathsf{role}[\mathsf{sID}^*] = \mathsf{responder}\), and the adversary \(\mathcal{A}\) has quantum access to its random oracles, we have

\[
\begin{aligned}
\textbf{Case 4} \le{} & 2S^2N \cdot \gamma(\mathit{\Pi}_{\text{PKE}}.\mathsf{Enc}) + \frac{2SN(q_{\mathsf{R}} + q_{\mathsf{I}})}{\sqrt{\lvert\mathcal{M}\rvert}} \\
& + 6SN\sqrt{(q_{\mathsf{R}} + q_{\mathsf{H}} + 1) \cdot \delta_{\text{P}}} + 32SN(q_{\mathsf{G}} + 1)^2 \cdot \delta_{\text{P}} \\
& + 22SN(q_{\mathsf{R}} + q_{\mathsf{H}} + q_{\mathsf{G}} + 1)^{1.5} \cdot \sqrt{\mathrm{Adv}^{\text{OW-CPA}}_{\mathit{\Pi}_{\text{PKE}}}(\mathcal{B}^*_b)}.
\end{aligned}
\]

Here \(\mathcal{B}\) has roughly the same running time as \(\mathcal{A}\).

*Proof.* The proof is similar to that of Lemma 14. We omit the details here. \(\Box\)

Finally, by combining Lemma 12, Lemma 13, Lemma 14, Lemma 15, and folding the OW-CPA adversaries against \(\mathit{\Pi}_{\text{PKE}}\) into one adversary \(\mathcal{B}_{\text{P}}\), we obtain

\[
\begin{aligned}
\mathrm{Adv}^{\text{KI-CK}^+}_{\mathsf{GC\text{-}AKE}}(\mathcal{A}) \le{} & 2S(SN + 2) \cdot \gamma(\mathit{\Pi}_{\text{PKE}}.\mathsf{Enc}) + 4S^3N^2 \cdot \gamma(\mathit{\Pi}_{\text{KEM}}.\mathsf{KeyGen}) \\
& + 2S^3N^2 \cdot \gamma(\mathit{\Pi}_{\text{KEM}}.\mathsf{Encap}) + 4S^2N^2 \cdot \delta_{\text{K}} + 96S^2N^2(q_{\mathsf{G}} + 3) \cdot \delta_{\text{P}} \\
& + \frac{8S^2N^2(q_{\mathsf{R}} + q_{\mathsf{I}})}{\sqrt{\lvert\mathcal{M}\rvert}} + 8S^2N^2(q_{\mathsf{H}} + 1) \cdot \sqrt{\mathrm{Adv}^{\text{OW-CPA}}_{\mathit{\Pi}_{\text{KEM}}}(\mathcal{B}_{\text{K}})} \\
& + 52S^2N^2(q_{\mathsf{G}} + 2q_{\mathsf{H}} + q_{\mathsf{I}} + q_{\mathsf{R}} + 1)^{1.5} \cdot \sqrt{\mathrm{Adv}^{\text{OW-CPA}}_{\mathit{\Pi}_{\text{PKE}}}(\mathcal{B}_{\text{P}})}.
\end{aligned}
\]

This completes the proof of Theorem 3.
