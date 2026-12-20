<!-- PDF page 1 -->

# AFS-KEX: pMAKE-BW and pUAKE-BW

Algorithm Specifications and Supporting Documentation

(version 1.0)

Yunlei Zhao, Biming Zhou, Zhixiang Zhao, Chaofeng Guan, Jian Weng, Songlin Li, Yifan Dong, Boyue Fang, Hanyu Wei, Wenqian Li, Weizhi Ao Xinsheng Zhang, Wenbo Guo, Jieyu Zheng, Zhenhao Zhang, Xiao Li

June 29, 2026

<!-- PDF page 2 -->

## Table of Contents

- 1 Introduction 3
- 1.1 Background 3
- 1.2 Overview of the Submitted AFS-KEX Proposals 4
- 1.3 Claimed Characteristics 5
- 2 Specification and Design Overview of pMAKE-BW and pUAKE-BW 7
- 2.1 BW-KEM 8
- 2.2 pMAKE-BW 10
- 2.3 pUAKE-BW 11
- 2.4 Security Analysis Overview 12
- 2.5 Technical Overview and Security Rationale 13
- 2.6 Parameter Selection. 16
- 2.7 Detailed Discussion on Claimed Characteristics 18
- 3 Analysis with respect to known attacks 24
- 3.1 Attacks against the underlying MLWE problem 24
- 3.2 Attacks exploiting decryption failures 25
- 4 Efficiency and Performance Evaluation 26
- 4.1 Reference and AVX2-optimized Benchmarking 26
- 4.2 ARM Cortex-M4 Benchmarking 28
- 5 Preliminaries 29
- 5.1 Cryptographic Primitives 29
- 5.2 (Quantum-Accessible) Random Oracle Model 30
- 6 Authenticated Forward-Secure KEM and Its Generic Construction 31
- 6.1 Authenticated Forward-Secure KEM 32
- 6.2 Authenticated Forward-Secure PKE 35
- 6.3 A General Construction of CCA-Secure AFS-KEM from CPA-Secure AFS-PKE 36
- 6.4 Security Analysis in the Random Oracle Model. 37
- 6.5 Security Analysis in the Quantum-Accessible Random Oracle Model. 40
- 7 AFS-KEM-BW: AFS-KEM Instantiations from BW-KEM 44
- 7.1 AFS-PKE-BW 44
- 7.2 AFS-KEM-BW 52
- 8 The post-eCK-PFS Security Model 55
- 8.1 Model syntax 55
- 8.2 Adversarial Capabilities 56
- 8.3 Match Soundness, Key Secrecy Security, and Freshness Predicates 56
- 8.4 Explicit Authentication 57
- 9 Authenticated Key Exchanges based on AFS-KEMs 58
- 9.1 The pMAKE Protocol and Freshness Predicate \(\mathsf{F}_{\mathsf{pMAKE}}\). 58
- 9.2 Key Secrecy 60
- 9.3 Match Soundness. 63
- 9.4 Explicit Authentication. 63
- 10 Full Security Analysis for pUAKE 63
- 10.1 The pUAKE Protocol and Freshness Predicate \(\mathsf{F}_{\mathsf{pUAKE}}\). 63
- 10.2 Key Secrecy of the pUAKE protocols 64
- 10.3 Full Analysis for Lemmas 10.3, 10.4, 10.5, and 10.7 66
- 10.4 Init-Explicit Authentication Analysis for pUAKE 75
- 11 Full Security Analysis for pMAKE 77
- 11.1 Key Secrecy of the pMAKE protocols. 77
- 11.2 Full Analysis for Lemmas 11.1, 11.2, 11.3, and 11.4 80
- 11.3 Explicit Authentication Analysis for pMAKE 94

<!-- PDF page 3 -->

## 1 Introduction

### 1.1 Background

**Post-Quantum Cryptography.** Classical public-key cryptographic systems based on RSA [RSA78] and Diffie–Hellman [DH76] face a fundamental threat from quantum computing due to Shor's algorithm [Sho94]. To address this challenge, the U.S. National Institute of Standards and Technology (NIST) initiated a post-quantum cryptography standardization process in 2016, aiming to standardize public-key encryption, key encapsulation mechanisms (KEMs), and digital signatures resistant to quantum adversaries. In 2024, NIST published its first PQC standards, including ML-KEM, ML-DSA, and SLH-DSA [Nat24b, Nat24a, Nat24c]. In 2025, NIST additionally selected the code-based KEM HQC [MAB<sup>+</sup>25] as a complementary alternative to lattice-based ML-KEM, reflecting an emphasis on cryptographic diversity.

**Signature-Free Post-Quantum Authenticated Key Exchange.** Authenticated key exchange (AKE) is a fundamental primitive in cryptography that enables two parties to establish a shared session key [BR94]. With the rapid advancement of post-quantum cryptography, designing post-quantum (PQ) secure AKEs has become a central research focus [Nat17, SSW20, SFG25]. Authentication in PQ AKEs can be realized using PQ digital signatures. However, PQ signature schemes such as ML-DSA incur significantly higher communication and computational overhead than PQ KEMs such as ML-KEM at comparable security levels. As a result, KEM-based authentication approaches have emerged as an attractive alternative for constructing PQ AKE protocols and have been widely studied in the literature [BCGP08, FSXY12, FSXY13, HKSU20, LL23, PWZ23, PZ23, BCL<sup>+</sup>26]. Moreover, such approaches have also been explored in practical protocol designs, including PQ WireGuard [HNS<sup>+</sup>21, HKNW25a], KEMTLS [SSW20], and PQ IKE [WS25].

To achieve (perfect) forward secrecy and mutual (resp. unilateral) authentication, KEM-based AKE constructions [FSXY12, HKSU20] typically require **three** (resp. **two**) KEM instances<sup>1</sup> in parallel: one CPA-secure KEM w.r.t. an ephemeral public key and two (resp. one) CCA-secure KEMs w.r.t. the long-term public keys. As a result, such constructions entail the transmission of three (resp. two) PQ KEM ciphertexts, leading to substantial communication overhead in the post-quantum setting, since PQ KEMs have much larger public keys and ciphertexts than their classical counterparts. For example, ML-KEM-512 employs public keys of 800 bytes and ciphertexts of 768 bytes for 128-bit security, whereas the classical Curve25519-based DH-KEM [LHT16] uses public keys and ciphertexts of only 32 bytes. To mitigate this cost, a line of work [XLL<sup>+</sup>18, HKNW25a, BCL<sup>+</sup>26] has studied how to reduce the overall length of two ciphertexts arising in KEM-based AKEs. Recall that each ML-KEM ciphertext consists of a pair \((\mathbf{u}, \mathsf{v})\), where \(\mathbf{u}\) is the dominant polynomial vector and \(\mathsf{v}\) is a polynomial element. The basic idea in prior work is to let two KEM ciphertexts share a common component, thereby reducing the communication bandwidth. In particular, the work of [XLL<sup>+</sup>18] proposes Twin-Kyber, derived from ML-KEM/Kyber [Nat24b, BDK<sup>+</sup>18], which reduces ciphertext size by combining the two \(v\) polynomial components into a single polynomial. Subsequent independent works propose more compact constructions derived from ML-KEM, including Maul proposed in [BCL<sup>+</sup>26] and Rebar proposed in [HKNW25a] <sup>2</sup>. Both constructions achieve further ciphertext savings by reusing the dominant polynomial vector \(\mathbf{u}\) [KKPP20]. The security of Maul and Rebar is proven under the Hint-MLWE assumption [KLSS23], which is relatively new and not extensively studied compared to the standard MLWE assumption [LS15]. Moreover, their concrete parameter choices in practical instantiations additionally rely on some heuristic assumptions [DJK<sup>+</sup>25, HKNW25a, BCL<sup>+</sup>26]. In particular, all these works [XLL<sup>+</sup>18, HKNW25a, BCL<sup>+</sup>26] require modifying the underlying structure of ML-KEM in accordance with two dependent ciphertexts. Notably, the frameworks of [FSXY12, HKSU20] are also not directly compatible with the ML-KEM standard: the former requires changing how randomness is derived in the Encaps algorithm, while the latter relies on a PKE-level formulation rather than a direct KEM interface.

<sup>1</sup> The protocols in [HKSU20] are based on PKEs rather than KEMs, and apply the Fujisaki–Okamoto transform at the protocol level to reduce computational overhead, while the communication costs remain essentially unchanged.

<sup>2</sup> The work of [HKNW25a] formulates Rebar in the Reinforced-KEM setting and demonstrates its application to PQ WireGuard.

<!-- PDF page 4 -->

**Limitations and Open Challenges in Signature-Free PQ AKE.** We summarize the limitations and open challenges in existing signature-free PQ AKE protocols as follows:

- To the best of our knowledge, no PFS-secure AKE protocol achieves mutual (resp. unilateral) authentication while exchanging only two (resp. one) standard KEM ciphertext(s)<sup>3</sup>. Here, "standard" refers to native ciphertexts (e.g., those of ML-KEM). This has remained a long-standing open question in the literature.
- For an *efficient* construction of AKE from KEMs, to the best of our knowledge, there is still no lattice-based PFS-secure AKE protocol that achieves computational symmetry. This constitutes another long-standing open problem in lattice-based PQC.<sup>4</sup> This limitation stems from the asymmetric nature of lattice-based key encapsulation mechanisms. Nevertheless, computational symmetry remains desirable for practical AKE deployment [BMS19], particularly when both roles may run on constrained platforms such as smart cards or sensor nodes, as it can simplify implementation, facilitate dataflow optimization, and reduce code size, circuit area, and reconfiguration overhead.
- Existing analyses of PQ AKEs typically assume that the peer's identity, and hence the peer's long-term public key, is fixed and known at or before session initiation. This pre-specified-identity viewpoint is convenient for formal modeling, but it does not reflect most deployed authenticated handshake protocols in practice. As illustrated by Internet Key Exchange (IKE) protocols and their formal analyses [CH98, CK01, CK02, KHN<sup>+</sup>14], a party may be activated with only partial information about its peer, such as an IP address, and learn the authenticated peer identity only during protocol execution. The same phenomenon appears in TLS-style deployments: a client is often invoked with a service name, URL, or IP address, while the authenticated identity and the corresponding long-term public key are obtained and validated from the certificate chain during the handshake [Res18]. Also, even in TLS-style settings, a client usually does not interact with a fixed server, and thus it is not reasonable to assume a client knows in advance the server's public key before the session begins. Indeed, in TLS, the server's certificate and public key are sent with ServerHello.

  This more general and practically common formulation is known as the *post-specified identity* (post-id) setting [CK02].<sup>5</sup> To the best of our knowledge, no general PQ AKE protocol has been explicitly designed and formally analyzed in the post-id setting.

### 1.2 Overview of the Submitted AFS-KEX Proposals

**Framework overview.** *AFS-KEX* denotes a family of signature-free, post-quantum authenticated key-exchange protocols in the post-specified-identity setting [CK02]. The general framework underlying AFS-KEX, including pMAKE and pUAKE, was recently introduced in work [ZZZ<sup>+</sup>26]. The framework is designed to achieve the following objectives:

1. exchange of at most two standard KEM ciphertexts and two standard KEM public keys,
2. computational symmetry between communicating parties,
3. perfect forward secrecy (PFS),
4. explicit authentication and key confirmation,
5. strong resilience to secret-state exposure,
6. strong resistance to decryption-failure attacks,
7. compatibility with lattice-based KEM standards under the standard MLWE assumption, and

<sup>3</sup> We focus on KEM components, which dominate the overall communication cost in the post-quantum setting, and therefore omit symmetric-key components such as MAC tags.

<sup>4</sup> A trivial yet *inefficient* way to achieve symmetry in lattice-based AKE is to let both parties run two CPA-secure KEMs in parallel. However, this redundant approach further increases both computational and communication overhead.

<sup>5</sup> In [CK02], parties are assumed to know all users' long-term public keys in advance, while the intended peer identity is not fixed prior to protocol execution. In contrast, our setting assumes that both the peer identity and the relevant long-term public keys may be unknown at session initiation, capturing a broader class of deployment scenarios.

<!-- PDF page 5 -->

8. provable security in the random oracle model (ROM) [BR94] and the quantum-accessible random oracle model (QROM) [BDF<sup>+</sup>11] under the post-id eCK-PFS setting.

**Core primitive AFS-KEM and BW-KEM instantiation.** The central building block of the AFS-KEX framework is an *authenticated forward-secure KEM* (AFS-KEM), which integrates authentication and forward secrecy directly into a KEM abstraction. This is achieved by combining static and ephemeral key material into a composite public-key interface, enabling a unified treatment of authentication and key establishment. Intuitively, an AFS-KEM can be efficiently instantiated from a standard KEM whose public-key structure satisfies a mild homomorphic compatibility property. This property is satisfied by several common post-quantum KEMs, including MLWE-based schemes such as the NIST-standardized ML-KEM [Nat24b], as well as code-based schemes such as HQC [MAB<sup>+</sup>25].

For the concrete instantiation, we realize AFS-KEM using BW-KEM [LZS<sup>+</sup>26], an MLWE-based KEM built around Barnes–Wall lattice codes, which is also a submission to NGCC with proposal number `PKCKEM-297000`. BW-KEM adopts a scalable nested lattice coding framework as the core error-correcting component, which enables improved concrete security margins, more compact ciphertexts, and significantly lower decryption failure rates. We denote the resulting instantiation by AFS-KEM-BW. This construction is a higher-level composition that directly leverages the underlying BW-KEM primitive. In particular, the encapsulation and decapsulation procedures remain identical to those of BW-KEM. The main modification is the introduction of a composite public key `cpk`, obtained by combining a long-term public key and an ephemeral public key. The standard BW-KEM encapsulation and decapsulation algorithms are then applied to this derived key material. Specifically, AFS-KEM-BW and BW-KEM can share most of the software code or hardware circuits, significantly simplifying deployment.

**Submitted protocol specifications.** Based on AFS-KEM-BW, the submitted AFS-KEX-BW suite consists of two concrete protocols: pMAKE-BW and pUAKE-BW; see Fig. 18 and Fig. 7, respectively. These protocols are obtained by instantiating the generic pMAKE and pUAKE frameworks with AFS-KEM-BW. The primary proposal is the mutually authenticated pMAKE-BW protocol. As a secondary and complementary proposal, this submission also specifies a unilaterally authenticated variant pUAKE-BW intended for settings where only one party is authenticated.

The two submitted protocols are summarized as follows:

- pMAKE-BW is the main submitted protocol. It is a four-round mutually authenticated AKE protocol satisfying all the properties (1)–(7) defined above.
- pUAKE-BW is a secondary submitted protocol. It is a three-round unilaterally authenticated AKE protocol designed to satisfy properties (1), (3), and (5)–(7).

**Security model and analysis.** Both protocols are analyzed in a post-specified-identity extension of the eCK-PFS framework [LLM07, CF12, BCL<sup>+</sup>26, CK02]. Within this model, we establish key secrecy of pMAKE-BW and pUAKE-BW in both the ROM and the QROM. We also establish explicit authentication for both protocols, following the standard treatment of explicit authentication in authenticated key exchange [SSW20, BCL<sup>+</sup>26].

### 1.3 Claimed Characteristics

The AFS-KEX-BW algorithm suite, consisting of pMAKE-BW and pUAKE-BW, exhibits the following main characteristics. This subsection provides only a brief overview; detailed discussions are given in Section 2.7.

1. **Compact KEM-based authenticated key exchange.** The pMAKE-BW protocol is a mutually authenticated KEM-based key-exchange protocol with low communication overhead. It transmits only two standard BW-KEM public keys, two standard BW-KEM ciphertexts, two identity strings, and two \(\lambda\)-bit one-time-pad ciphertexts, where \(\lambda\) denotes the target security parameter. Similarly, pUAKE-BW is a unilaterally authenticated variant that transmits only one standard BW-KEM public key, one standard BW-KEM ciphertext, one identity string, and one \(\lambda\)-bit one-time-pad ciphertext. In contrast, straightforward adaptations of existing KEM-based AKE protocols [BCGP08, FSXY12, FSXY13, HKSU20, LL23, PWZ23, PZ23] to the post-id setting with PFS would naturally transmit an additional post-quantum KEM public key and an additional

<!-- PDF page 6 -->

post-quantum KEM ciphertext to provide the corresponding unilateral or mutual authentication guarantees. This compact structure is particularly valuable in the post-quantum setting, where bandwidth often dominates real-world efficiency.

2. **Round-efficient in the post-id setting.** The submitted protocols match the natural round complexity for KEM-based authenticated key exchange in the post-id setting with perfect forward secrecy. In particular, a direct adaptation of existing KEM-based authenticated key-exchange protocols [BCGP08, FSXY12, FSXY13, HKSU20, LL23, PWZ23, PZ23, BCL<sup>+</sup>26], to support deployment with PFS security in the general and popular setting where the peer's identity and public key are not fixed and known in advance, leads to four rounds for mutual authentication. Intuitively, the first round conveys the initiator's static KEM public-key material \(\mathsf{pk}_A\); the second round conveys the responder's static KEM public-key material \(\mathsf{pk}_B\), a KEM ciphertext \(\mathsf{ct}_A\) corresponding to \(\mathsf{pk}_A\), and the responder's ephemeral KEM public-key material \(\mathsf{pk}_e\); the third round conveys KEM ciphertexts \(\mathsf{ct}_B\) and \(\mathsf{ct}_e\) corresponding to the responder's static and ephemeral KEM public keys, respectively, together with a MAC tag; and the fourth round conveys a final MAC tag. We remark that the fourth round is critical for ensuring perfect forward security (PFS) as well as explicit authentication and key confirmation. Accordingly, pMAKE-BW completes in four rounds, while pUAKE-BW completes in three rounds for unilateral authentication. Thus, AFS-KEX does not increase the round complexity compared with straightforward adaptations of existing KEM-based AKE designs to the general and popular deployment setting.
3. **Compatibility with standard post-quantum KEMs.** The pMAKE and pUAKE constructions are compatible with standard post-quantum KEMs whose public-key structure satisfies mild linearity or homomorphic properties. This includes MLWE-based KEMs such as BW-KEM and ML-KEM, LWE-based KEMs such as FrodoKEM [LBES25], and code-based KEMs such as HQC. For each such underlying KEM, the corresponding AFS-KEM construction can be instantiated directly by reusing the underlying KEM's encapsulation and decapsulation algorithms.

   In particular, the submitted protocols pMAKE-BW and pUAKE-BW are instantiated directly from BW-KEM without modifying its underlying encapsulation and decapsulation algorithms. That is, pMAKE-BW and pUAKE-BW can share most of the software code or hardware circuits of BW-KEM, significantly simplifying deployment. This interface-level compatibility facilitates the integration of post-quantum KEMs into authenticated key-exchange protocols, enables reuse of existing cryptographic libraries, and preserves consistency between the KEM layer and the key-exchange layer, thereby supporting incremental, low-friction deployment.
4. **Computational symmetry.** The protocol pMAKE-BW achieves computational symmetry, in the sense that both parties perform the same cryptographic operations. This property is desirable for practical AKE deployment [BMS19], especially when both protocol roles may be implemented on constrained platforms such as smart cards or sensor nodes. It can simplify implementation, facilitate dataflow optimization, and reduce code size, circuit area, and reconfiguration overhead.
5. **Support for post-specified identity setting.** Both protocols support the post-specified-identity setting, where the peer identity and the corresponding long-term public key need not be fixed at session initiation. Instead, they are learned and authenticated during protocol execution, and are then bound to the resulting session transcript. This captures IKE-style deployments in which an initiator may start a session using only the responder's IP address, while the peer's authenticated identity and corresponding long-term public key are established only later through the identity and certificate exchange in the handshake [CH98, CK01, CK02, KHN<sup>+</sup>14]. It also captures TLS-style deployments, where a client may initially know only a service name, URL, or IP address, while the authenticated identity and long-term public key are obtained and validated from the certificate chain during the handshake [Res18].
6. **Stronger resilience to secret-state exposure.** The protocol pMAKE-BW provides stronger resilience to (pre-computable) secret-state exposure. Its key derivation uses KEM-derived secret values associated with four KEM public-key components, namely the static and ephemeral public-key components of the initiator and the static and ephemeral public-key components of the responder. This four-way contributory structure gives pMAKE-BW stronger robustness than existing mutually authenticated KEM-based protocols [BCL<sup>+</sup>26, HKNW25a]. Those protocols typically involve only three such KEM public-key components, because only one party contributes

<!-- PDF page 7 -->

ephemeral KEM public-key material. Therefore, against a passive adversary with secret-state exposure, the session-key secrecy of pMAKE-BW is preserved as long as at least one of the four components remains uncompromised, whereas in the prior designs [BCL<sup>+</sup>26, HKNW25a], compromising the three corresponding secret sources already suffices to recover the session key. Moreover, the dynamic online generation nature of the composite public key makes it immune to KCI-style attacks caused by the leakage of the key encapsulated with the peer's static public key in existing KEM-based protocols. More details are discussed in Remark 9.1 (page 60).

7. **Stronger resilience to decryption-failure attacks.** The AFS-KEX framework inherits the security properties of an ephemeral KEX: the long-term KEM public-key material is combined with fresh ephemeral public-key material on a per-session basis. Both submitted protocols therefore achieve stronger resilience to decryption-failure attacks (DFAs) than standard KEM-based AKEs. This per-session re-randomization substantially limits key-recovery attacks against ML-KEM that exploit and amplify decryption failures (e.g., [DGJ<sup>+</sup>19, DRV20, BS20, DB22, AWK<sup>+</sup>25]).
8. **Signature-free design.** Authentication in both submitted protocols is achieved without relying on post-quantum digital signatures. Instead, it is realized solely through KEM-based mechanisms. This approach simplifies protocol composition and avoids reliance on post-quantum signature schemes such as ML-DSA, whose performance and bandwidth overheads are typically higher than those of KEM-based mechanisms such as ML-KEM.
9. **Perfect forward secrecy.** Both pMAKE-BW and pUAKE-BW achieve perfect forward secrecy by deriving session keys from fresh ephemeral KEM key material generated for each session. Consequently, session keys established in completed sessions remain indistinguishable from random even if long-term secret keys are compromised at a later time.
10. **Provable security in the ROM and QROM under the MLWE assumption.** The security of both protocols is established in the random-oracle model (ROM) and the quantum random-oracle model (QROM) under the standard MLWE assumption. In addition, both protocols are shown to satisfy explicit authentication and match soundness, following the security frameworks of [SSW20, BCL<sup>+</sup>26].
11. **Compatibility with identity-hiding deployment.** The AFS-KEX design is compatible with optional deployment profiles that provide identity-hiding properties. Identity hiding can be an important feature in privacy-sensitive applications, where exposing the identity string or certificate during the handshake may leak sensitive metadata about the communicating party. In particular, such a profile can be obtained in a common-reference-string (CRS) setting where all users share the same public matrix \(\mathbf{A}\), or equivalently the same public seed \(\mathsf{seed}_{\mathbf{A}}\) used to generate \(\mathbf{A}\). The identity string or certificate can then be transmitted in encrypted form, Therefore, without changing the main AFS-KEM interface, the same design can support identity-hiding credential transmission as an optional deployment profile. We note that the CRS setting is common in ECC-based cryptography, where all users in a system use the same group and the same generator, corresponding to the matrix \(\mathbf{A}\) in LWE-based cryptography. Multi-user security in this common-\(\mathbf{A}\) setting can be reduced to the underlying MLWE assumption by a standard hybrid argument, with the factor-\(n\) loss in advantage for a system of \(n\) users.

## 2 Specification and Design Overview of pMAKE-BW and pUAKE-BW

This section specifies the submitted key-exchange protocols pMAKE-BW and pUAKE-BW, which are constructed directly from BW-KEM. In this specification, we omit the intermediate AFS-KEM-BW construction layer and describe the protocols directly over BW-KEM.

For both protocols, we assume that all party identities are unique and that a public certification authority (CA) binds identities to their corresponding long-term public keys. The CA may be instantiated using standard mechanisms, such as public-key infrastructures (PKI), certificate validation, or trusted public directories. Formally, the CA is modeled as a trusted verification predicate \(\mathsf{CA}_{\mathsf{Verf}}(\mathsf{id}, \mathsf{pk}) \in \{0, 1\}\), which outputs 1 if and only if \(\mathsf{pk}\) is the certified long-term public key associated with identity \(\mathsf{id}\).

<!-- PDF page 8 -->

### 2.1 BW-KEM

BW-KEM [LZS<sup>+</sup>26] introduces a unified framework that integrates structured, low-dimensional Barnes-Wall lattice codes into high-dimensional module-lattice constructions. Unlike conventional approaches that rely on direct modulation or concatenation with classical error-correcting codes, BW-KEM adopts a scalable nested lattice coding scheme as the core error correction mechanism. This design not only enhances error tolerance but also enables a rigorous analysis of the DFR without relying on independence assumptions on noise coefficients. The parameters of the nested lattice code, such as dimension and scaling factors, can be adjusted to accommodate different security levels and application requirements. This flexibility enables fine-grained trade-offs among concrete security margins, ciphertext compactness, error resilience, and computational efficiency.

**Notation.** Let \(N\), \(q\), \(k\), and \(\lambda\) be positive integers, where \(k\) denotes the module rank and \(\lambda\) denotes the security parameter. We define \(\mathcal{R}_q = \mathbb{Z}_q[x]/(x^N + 1)\), where \(N = 2^f\) such that \(x^N + 1\) is the \(2N\)-th cyclotomic polynomial.

Let \(n = 2^{\nu}\) and \(\tau\) be the coding parameters used by the nested-lattice encoding, and assume that \(n\) divides \(N\). Define \(\mu_0 := \tau n - \frac{n}{4}(\nu - 1)\). Accordingly, the message space is \(\mathcal{M} = \{0, 1\}^{\frac{N}{n}\mu_0}\). Let \(\hat{q}\) denote the decoding modulus used in PolyDecode.

By default, regular font letters denote elements in \(\mathcal{R}_q\), bold lower-case letters denote column vectors, and bold upper-case letters denote matrices. For a column vector \(\mathbf{v}\) and a matrix \(\mathbf{A}\), we write \(\mathbf{v}^T\) and \(\mathbf{A}^T\) for their transposes, respectively.

Given any real number \(x\), \(\lfloor x \rceil\) denotes rounding to the closest integer, with ties rounded up. For an even positive integer \(\alpha\), let \(r' = r \bmod^{\pm} \alpha\) denote the unique integer in \((-\alpha/2, \alpha/2]\) such that \(\alpha \mid (r - r')\); for an odd positive integer \(\alpha\), the interval is \((-(\alpha - 1)/2, (\alpha - 1)/2]\). For any positive integer \(\alpha\), let \(r' = r \bmod^{+} \alpha\) denote the unique integer in \([0, \alpha)\) such that \(\alpha \mid (r - r')\). We write \(r' = r \bmod \alpha\) when the distinction between these two representatives is irrelevant.

For any \(f \in \mathbb{Z}_q\), we write \(\lVert f \rVert_\infty\) for \(\lvert f \bmod^{\pm} q \rvert\). For \(w = \sum_{i=0}^{N-1} f_i x^i \in \mathcal{R}_q\), we define \(\lVert w \rVert_\infty = \max_i \lVert f_i \rVert_\infty\). Similarly, for \(\mathbf{w} = (w_1, \ldots, w_k) \in \mathcal{R}_q^k\), we define \(\lVert \mathbf{w} \rVert_\infty = \max_i \lVert w_i \rVert_\infty\).

For a finite set \(S\), \(x \xleftarrow{\$} S\) means that \(x\) is chosen uniformly at random from \(S\). For a probabilistic distribution \(D\), \(x \leftarrow D\) denotes sampling \(x\) according to \(D\). Given a positive integer \(\eta\), we define \(\mathcal{B}_\eta\) as the centered binomial distribution with parameter \(\eta\), where \(x \leftarrow \mathcal{B}_\eta\) can be sampled as \(x = \sum_{i=1}^{\eta} (a_i - b_i)\) for \((a_1, \ldots, a_\eta, b_1, \ldots, b_\eta) \xleftarrow{\$} \{0, 1\}^{2\eta}\). These sampling operations naturally extend coefficient-wise to polynomials and vectors over \(\mathcal{R}_q\).

We use deterministic seed-expansion algorithms to generate the objects used by BW-PKE. In the security analysis, this function is treated as a pseudorandom generator (PRG) in the standard model, or modeled as a random oracle. The algorithm SampleA expands a seed \(\rho \in \{0, 1\}^\lambda\) into a matrix \(\mathbf{A} \in \mathcal{R}_q^{k \times k}\). The algorithm \(\mathsf{SampleSE}_\eta\) expands a seed into a pair of vectors in \(\mathcal{B}_\eta^k \times \mathcal{B}_\eta^k\). The algorithms \(\mathsf{SampleR}_\eta\) and \(\mathsf{SampleE}_\eta\) expand a seed into, respectively, a vector in \(\mathcal{B}_\eta^k\) and a pair in \(\mathcal{B}_\eta^k \times \mathcal{B}_\eta\). Unless otherwise specified, all seeds and key strings used by BW-KEM have length \(\lambda\).

**BW-PKE.** The BW-PKE scheme is a lattice-based public-key encryption scheme over the ring \(\mathcal{R}_q\). Its public key consists of a seed \(\rho\), which deterministically generates the public matrix \(\mathbf{A}\), and a vector \(\mathbf{t}\) of the form \(\mathbf{t} = \mathbf{A}\mathbf{s} + \mathbf{e}\), where \(\mathbf{s}\) and \(\mathbf{e}\) are short vectors sampled from a centered binomial distribution. To encrypt a message, the encryption algorithm samples fresh short randomness, computes a noisy linear encoding of the public key, and adds an encoded version of the message before compression. Decryption uses the secret vector \(\mathbf{s}\) to remove the main linear term and then decodes the resulting polynomial to recover the message. The concrete algorithms of BW-PKE are given in Fig. 1.

**BW-KEM.** The key encapsulation mechanism BW-KEM is obtained from BW-PKE using a Fujisaki–Okamoto transform variant of [DHK<sup>+</sup>21]. In addition to the standard key-generation, encapsulation, and decapsulation algorithms, we expose deterministic key-combination interfaces for the construction of AFS-KEX. In particular, BW-KEM.EKeyGen takes an existing public key \(\mathsf{pk} = (\mathbf{t}, \rho)\) and an explicit seed \(\mathsf{seed} \in \{0, 1\}^\lambda\) as input. The seed \(\rho\) contained in \(\mathsf{pk}\) is used to regenerate the public matrix \(\mathbf{A}\), while the explicit input \(\mathsf{seed}\) is used to generate the ephemeral secret and error vectors.

We use random oracles \(\mathsf{H} : \{0, 1\}^* \to \{0, 1\}^\lambda \times \{0, 1\}^\lambda\) and \(\mathsf{H}_1 : \{0, 1\}^* \to \{0, 1\}^\lambda\). Thus the encapsulated key, the encryption randomness derived by \(\mathsf{H}\), and the implicit-rejection key are all \(\lambda\)-bit strings. The concrete algorithms of BW-KEM are given in Fig. 2.

<!-- PDF page 9 -->

**BW-PKE.KeyGen()**

1: \(\rho, \sigma \xleftarrow{\$} \{0, 1\}^\lambda\) \
2: \(\mathbf{A} := \mathsf{SampleA}(\rho) \in \mathcal{R}_q^{k \times k}\) \
3: \((\mathbf{s}, \mathbf{e}) := \mathsf{SampleSE}_{\eta_1}(\sigma) \in \mathcal{B}_{\eta_1}^k \times \mathcal{B}_{\eta_1}^k\) \
4: \(\mathbf{t} := \mathbf{A}\mathbf{s} + \mathbf{e}\) \
5: **return** \((\mathsf{pk} := (\mathbf{t}, \rho), \mathsf{sk} := \mathbf{s})\)

**BW-PKE.Enc** \((\mathsf{pk} = (\mathbf{t}, \rho), m; r \in \{0, 1\}^\lambda)\)

1: \(\mathbf{A} := \mathsf{SampleA}(\rho) \in \mathcal{R}_q^{k \times k}\) \
2: \(\mathbf{r} := \mathsf{SampleR}_{\eta_1}(r) \in \mathcal{B}_{\eta_1}^k\) \
3: \((\mathbf{e}_1, e_2) := \mathsf{SampleE}_{\eta_2}(r) \in \mathcal{B}_{\eta_2}^k \times \mathcal{B}_{\eta_2}\) \
4: \(\mathbf{u}_0 := \mathbf{A}^T \mathbf{r} + \mathbf{e}_1\) \
5: \(v_0 := \mathbf{t}^T \mathbf{r} + e_2\) \
6: \(\mathbf{u} := \mathsf{Compress}_{q, 2^{d_u}}(\mathbf{u}_0)\) \
7: \(v := \mathsf{Compress}_{q, 2^{d_v}}\left(v_0 + \lfloor \mathsf{PolyEncode}(m) \rceil\right)\) \
8: **return** \(c := (\mathbf{u}, v)\)

**BW-PKE.Dec** \((\mathsf{sk} = \mathbf{s}, c = (\mathbf{u}, v))\)

1: \(\mathbf{u}' := \mathsf{Decompress}_{2^{d_u}, q}(\mathbf{u})\) \
2: \(v' := \mathsf{Decompress}_{2^{d_v}, q}(v)\) \
3: \(w := \left\lfloor \frac{\hat{q}}{q}\left(v' - \mathbf{s}^T \mathbf{u}'\right) \right\rceil\) \
4: \(m' := \mathsf{PolyDecode}(w \bmod^{\pm} \hat{q})\) \
5: **return** \(m'\)

**PolyEncode** \(\left(m = \sum_{j=0}^{\frac{N}{n}\mu_0 - 1} m_j x^j \in \mathcal{M}\right)\)

1: **for** \(j\) **from** \(0\) **to** \(\frac{N}{n} - 1\) **do** \
2: &emsp;\(\mathbf{m}_j := (m_{\mu_0 j}, m_{\mu_0 j + 1}, \cdots, m_{\mu_0 j + \mu_0 - 1}) \in \{0, 1\}^{\mu_0}\) \
3: &emsp;\(\mathbf{w}_j := \mathsf{Encode}_{\mathcal{C}_{n, \tau(q/2^\tau)}}(\mathbf{m}_j) \in \mathbb{C}^{n/2}\) \
4: &emsp;Decompose \(\mathbf{w}_j\) into \(\mathbf{w}_j = \mathbf{a}_j + \mathbf{b}_j i\), where \(\mathbf{a}_j, \mathbf{b}_j \in \mathbb{R}^{n/2}\) \
5: &emsp;\((a_{j,0}, a_{j,1}, \cdots, a_{j,n/2-1}) := \mathbf{a}_j\), \((b_{j,0}, b_{j,1}, \cdots, b_{j,n/2-1}) := \mathbf{b}_j\) \
6: &emsp;\((w_j, w_{j+d}, \cdots, w_{j+(n-1)d}) := (a_{j,0}, b_{j,0}, \cdots, a_{j,n/2-1}, b_{j,n/2-1})\) \
7: **endfor** \
8: \(w := \sum_{j=0}^{N-1} w_j x^j\) \
9: **return** \(w\)

**PolyDecode** \(\left(w = \sum_{j=0}^{N-1} w_j x^j \in \mathcal{R}_{\hat{q}}\right)\)

1: **for** \(j\) **from** \(0\) **to** \(\frac{N}{n} - 1\) **do** \
2: &emsp;\(\mathbf{a}_j := (w_j, w_{j+2d}, \cdots, w_{j+(n-2)d}) \in \mathbb{R}^{n/2}\) \
3: &emsp;\(\mathbf{b}_j := (w_{j+d}, w_{j+3d}, \cdots, w_{j+(n-1)d}) \in \mathbb{R}^{n/2}\) \
4: &emsp;\(\mathbf{x}_j := \mathbf{a}_j + \mathbf{b}_j i \in \mathbb{C}^{n/2}\) \
5: &emsp;\(\mathbf{m}_j := \mathsf{Decode}_{\mathcal{C}_{n, \tau(\hat{q}/2^\tau)}}(\mathbf{x}_j) \in \{0, 1\}^{\mu_0}\) \
6: &emsp;\((m_{\mu_0 j}, m_{\mu_0 j + 1}, \cdots, m_{\mu_0 j + \mu_0 - 1}) := \mathbf{m}_j\) \
7: **endfor** \
8: \(m := \sum_{j=0}^{\frac{N}{n}\mu_0 - 1} m_j x^j \in \mathcal{M}\) \
9: **return** \(m\)

**Fig. 1.** Algorithms for BW-PKE.

**BW-KEM.KeyGen()**

1: \((\mathsf{pk}, \mathsf{sk}) \leftarrow \text{BW-PKE.KeyGen}()\) \
2: \(z \xleftarrow{\$} \{0, 1\}^\lambda\) \
3: **return** \((\mathsf{pk}' := \mathsf{pk}, \mathsf{sk}' := (\mathsf{sk}, z))\)

**BW-KEM.EKeyGen** \((\mathsf{pk} = (\mathbf{t}, \rho), \mathsf{seed} \in \{0, 1\}^\lambda)\)

1: \(\mathbf{A} := \mathsf{SampleA}(\rho) \in \mathcal{R}_q^{k \times k}\) \
2: \((\mathbf{s}_e, \mathbf{e}_e) := \mathsf{SampleSE}_{\eta_1}(\mathsf{seed}) \in \mathcal{B}_{\eta_1}^k \times \mathcal{B}_{\eta_1}^k\) \
3: \(\mathbf{t}_e := \mathbf{A}\mathbf{s}_e + \mathbf{e}_e\) \
4: **return** \((\mathsf{pk}_e := (\mathbf{t}_e, \rho), \mathsf{sk}_e := \mathbf{s}_e)\)

**BW-KEM.Encaps** \((\mathsf{pk})\)

1: \(m \xleftarrow{\$} \mathcal{M}\) \
2: \((K, r) := \mathsf{H}(\mathsf{ID}(\mathsf{pk}), m)\) \
3: \(c \leftarrow \text{BW-PKE.Enc}(\mathsf{pk}, m; r)\) \
4: **return** \((c, K)\)

**BW-KEM.Decaps** \(((\mathsf{sk}, z), c)\)

1: \(m' := \text{BW-PKE.Dec}(\mathsf{sk}, c)\) \
2: \((K', r') := \mathsf{H}(\mathsf{ID}(\mathsf{pk}), m')\) \
3: \(\widetilde{K} := \mathsf{H}_1(\mathsf{ID}(\mathsf{pk}), z, c)\) \
4: **if** \(m' = \bot\) **or** \(\text{BW-PKE.Enc}(\mathsf{pk}, m'; r') \neq c\) \
5: &emsp;**return** \(\widetilde{K}\) \
6: **else return** \(K'\)

**Fig. 2.** Algorithms for BW-KEM and the additional key generation algorithm used by AFS-KEX.

<!-- PDF page 10 -->

### 2.2 pMAKE-BW

The pMAKE-BW protocol is a mutually authenticated AKE protocol directly built from BW-KEM. It is the BW-KEM-based instantiation of the generic pMAKE construction. It uses two KEM shared secrets and a pseudorandom function PRF to derive the session key and the seed-protection keys. The protocol flow is depicted in Fig. 3 and proceeds as follows.

**Fig. 3.** The pMAKE-BW protocol constructed from BW-KEM.

> **[Figure description]** Two-party protocol flow, Initiator (left) and Responder (right), four messages (arrows drawn in blue).
>
> Header left: INITIATOR \((\mathsf{pk}_A = (\mathbf{t}_A, \rho_A), \mathsf{sk}_A = (\mathbf{s}_A, z_A), \mathsf{id}_A)\). Header right: RESPONDER \((\mathsf{pk}_B = (\mathbf{t}_B, \rho_B), \mathsf{sk}_B = (\mathbf{s}_B, z_B), \mathsf{id}_B)\).
>
> Initiator, before message 1:
>
> - \(\mathsf{seed}_A \xleftarrow{\$} \{0, 1\}^\lambda\)
> - \((\mathsf{pk}_e^A = (\mathbf{t}_e^A, \rho_A), \mathsf{sk}_e^A = \mathbf{s}_e^A) \leftarrow \text{BW-KEM.EKeyGen}(\mathsf{pk}_A, \mathsf{seed}_A)\)
> - \(\mathbf{t}_c^A \leftarrow \mathbf{t}_A + \mathbf{t}_e^A, \; \mathsf{cpk}_A \leftarrow (\mathbf{t}_c^A, \rho_A)\)
> - \(\mathsf{csk}_A \leftarrow (\mathbf{s}_A + \mathbf{s}_e^A, z_A)\)
>
> Message 1, Initiator \(\to\) Responder: \(\mathsf{cpk}_A\)
>
> Responder, after message 1:
>
> - **Parse** \(\mathsf{cpk}_A := (\mathbf{t}_c^{A'}, \rho_A')\)
> - \(\mathsf{seed}_B \xleftarrow{\$} \{0, 1\}^\lambda\)
> - \((\mathsf{pk}_e^B = (\mathbf{t}_e^B, \rho_B), \mathsf{sk}_e^B = \mathbf{s}_e^B) \leftarrow \text{BW-KEM.EKeyGen}(\mathsf{pk}_B, \mathsf{seed}_B)\)
> - \(\mathbf{t}_c^B \leftarrow \mathbf{t}_B + \mathbf{t}_e^B, \; \mathsf{cpk}_B \leftarrow (\mathbf{t}_c^B, \rho_B)\)
> - \(\mathsf{csk}_B \leftarrow (\mathbf{s}_B + \mathbf{s}_e^B, z_B)\)
> - \((\mathsf{ct}_A, \mathsf{K}_A) \xleftarrow{\$} \text{BW-KEM.Encaps}(\mathsf{cpk}_A)\)
>
> Message 2, Responder \(\to\) Initiator: \((\mathsf{cpk}_B, \mathsf{ct}_A)\)
>
> Initiator, after message 2:
>
> - **Parse** \(\mathsf{cpk}_B := (\mathbf{t}_c^{B'}, \rho_B')\)
> - \(\mathsf{K}_A' \leftarrow \text{BW-KEM.Decaps}(\mathsf{csk}_A, \mathsf{ct}_A)\)
> - **if** \(\mathsf{K}_A' = \bot\) : **abort**
> - \((\mathsf{ct}_B, \mathsf{K}_B) \xleftarrow{\$} \text{BW-KEM.Encaps}(\mathsf{cpk}_B)\)
> - \((\mathsf{K}_{\mathsf{SESSION}}, \mathsf{K}_{\mathsf{ENC}}^A, \mathsf{K}_{\mathsf{ENC}}^B) \leftarrow \mathsf{PRF}(\mathsf{K}_A', \mathsf{K}_B)\)
> - \(\mathsf{c}_{\mathsf{seed}}^A \leftarrow \mathsf{K}_{\mathsf{ENC}}^A \oplus \mathsf{seed}_A\)
>
> Message 3, Initiator \(\to\) Responder: \((\mathsf{id}_A, \mathsf{ct}_B, \mathsf{c}_{\mathsf{seed}}^A)\)
>
> Responder, after message 3:
>
> - \(\mathsf{K}_B' \leftarrow \text{BW-KEM.Decaps}(\mathsf{csk}_B, \mathsf{ct}_B)\)
> - **if** \(\mathsf{K}_B' = \bot\) : **abort**
> - \((\mathsf{K}_{\mathsf{SESSION}}, \mathsf{K}_{\mathsf{ENC}}^A, \mathsf{K}_{\mathsf{ENC}}^B) \leftarrow \mathsf{PRF}(\mathsf{K}_A, \mathsf{K}_B')\)
> - \(\mathsf{seed}_A' \leftarrow \mathsf{c}_{\mathsf{seed}}^A \oplus \mathsf{K}_{\mathsf{ENC}}^A\)
> - \((\mathsf{pk}_e^{A'} = (\mathbf{t}_e^{A'}, \rho_A'), \mathsf{sk}_e^{A'} = \mathbf{s}_e^{A'}) \leftarrow \text{BW-KEM.EKeyGen}(\mathsf{cpk}_A, \mathsf{seed}_A')\)
> - \(\mathsf{pk}_A' \leftarrow (\mathbf{t}_c^{A'} - \mathbf{t}_e^{A'}, \rho_A')\)
> - **if** \(\mathsf{CA}_{\mathsf{Verf}}(\mathsf{id}_A, \mathsf{pk}_A') \neq 1\) : **abort**
> - \(\mathsf{c}_{\mathsf{seed}}^B \leftarrow \mathsf{K}_{\mathsf{ENC}}^B \oplus \mathsf{seed}_B\)
> - **accept** \(\mathsf{K}_{\mathsf{SESSION}}\)
>
> Message 4, Responder \(\to\) Initiator: \((\mathsf{id}_B, \mathsf{c}_{\mathsf{seed}}^B)\)
>
> Initiator, after message 4:
>
> - \(\mathsf{seed}_B' \leftarrow \mathsf{c}_{\mathsf{seed}}^B \oplus \mathsf{K}_{\mathsf{ENC}}^B\)
> - \((\mathsf{pk}_e^{B'} = (\mathbf{t}_e^{B'}, \rho_B'), \mathsf{sk}_e^{B'} = \mathbf{s}_e^{B'}) \leftarrow \text{BW-KEM.EKeyGen}(\mathsf{cpk}_B, \mathsf{seed}_B')\)
> - \(\mathsf{pk}_B' \leftarrow (\mathbf{t}_c^{B'} - \mathbf{t}_e^{B'}, \rho_B')\)
> - **if** \(\mathsf{CA}_{\mathsf{Verf}}(\mathsf{id}_B, \mathsf{pk}_B') \neq 1\) : **abort**
> - **accept** \(\mathsf{K}_{\mathsf{SESSION}}\)

- *Setup.* The setup algorithm takes the security parameter and the BW-KEM parameter set as input, and outputs the public parameters for pMAKE-BW, including the BW-KEM parameters, the pseudorandom function PRF, and the certification-authority verification algorithm \(\mathsf{CA}_{\mathsf{Verf}}\).
- *Long-term key generation.* For each party \(U\) with a unique identity \(\mathsf{id}_U\), the key-generation algorithm samples a random seed and runs BW-KEM.KeyGen to generate \((\mathsf{pk}_U, \mathsf{sk}_U)\), where \(\mathsf{pk}_U = (\mathbf{t}_U, \rho_U)\) and \(\mathsf{sk}_U = (\mathbf{s}_U, z_U)\). The public key \(\mathsf{pk}_U\) is registered and bound to \(\mathsf{id}_U\) by the certification authority.
- *Round 1 (Initiator \(\to\) Responder).* The initiator \(A\) samples \(\mathsf{seed}_A\) and derives \((\mathsf{pk}_e^A, \mathsf{sk}_e^A) \leftarrow\) BW-KEM.EKeyGen\((\mathsf{pk}_A, \mathsf{seed}_A)\), where \(\mathsf{pk}_e^A = (\mathbf{t}_e^A, \rho_A)\) and \(\mathsf{sk}_e^A = \mathbf{s}_e^A\). It computes \(\mathbf{t}_c^A = \mathbf{t}_A + \mathbf{t}_e^A\), \(\mathsf{cpk}_A = (\mathbf{t}_c^A, \rho_A)\), and \(\mathsf{csk}_A = (\mathbf{s}_A + \mathbf{s}_e^A, z_A)\), and sends \(\mathsf{cpk}_A\) to \(B\).
- *Round 2 (Responder \(\to\) Initiator).* Upon receiving \(\mathsf{cpk}_A = (\mathbf{t}_c^{A'}, \rho_A')\), the responder \(B\) samples \(\mathsf{seed}_B\) and derives \((\mathsf{pk}_e^B, \mathsf{sk}_e^B) \leftarrow\) BW-KEM.EKeyGen\((\mathsf{pk}_B, \mathsf{seed}_B)\), where \(\mathsf{pk}_e^B = (\mathbf{t}_e^B, \rho_B)\) and \(\mathsf{sk}_e^B = \mathbf{s}_e^B\). It computes \(\mathbf{t}_c^B = \mathbf{t}_B + \mathbf{t}_e^B\), \(\mathsf{cpk}_B = (\mathbf{t}_c^B, \rho_B)\), and \(\mathsf{csk}_B = (\mathbf{s}_B + \mathbf{s}_e^B, z_B)\). It then computes \((\mathsf{ct}_A, \mathsf{K}_A) \xleftarrow{\$}\) BW-KEM.Encaps\((\mathsf{cpk}_A)\) and sends \((\mathsf{cpk}_B, \mathsf{ct}_A)\) to \(A\).
- *Round 3 (Initiator \(\to\) Responder).* Upon receiving \((\mathsf{cpk}_B = (\mathbf{t}_c^{B'}, \rho_B'), \mathsf{ct}_A)\), the initiator decapsulates \(\mathsf{ct}_A\) using \(\mathsf{csk}_A\) to obtain \(\mathsf{K}_A'\); if decapsulation fails, it aborts. Otherwise, it computes \((\mathsf{ct}_B, \mathsf{K}_B) \xleftarrow{\$}\) BW-KEM.Encaps\((\mathsf{cpk}_B)\) and derives \((\mathsf{K}_{\mathsf{SESSION}}, \mathsf{K}_{\mathsf{ENC}}^A, \mathsf{K}_{\mathsf{ENC}}^B) \leftarrow \mathsf{PRF}(\mathsf{K}_A', \mathsf{K}_B)\). It sets \(\mathsf{c}_{\mathsf{seed}}^A \leftarrow \mathsf{K}_{\mathsf{ENC}}^A \oplus \mathsf{seed}_A\) and sends \((\mathsf{id}_A, \mathsf{ct}_B, \mathsf{c}_{\mathsf{seed}}^A)\) to \(B\).

<!-- PDF page 11 -->

- *Round 4 (Responder \(\to\) Initiator).* Upon receiving \((\mathsf{id}_A, \mathsf{ct}_B, \mathsf{c}^A_{\mathsf{seed}})\), the responder decapsulates \(\mathsf{ct}_B\) using \(\mathsf{csk}_B\) to obtain \(\mathsf{K}'_B\); if decapsulation fails, it aborts. Otherwise, it derives \((\mathsf{K}_{\mathsf{SESSION}}, \mathsf{K}^A_{\mathsf{ENC}}, \mathsf{K}^B_{\mathsf{ENC}}) \leftarrow \mathsf{PRF}(\mathsf{K}_A, \mathsf{K}'_B)\). It recovers \(\mathsf{seed}'_A \leftarrow \mathsf{c}^A_{\mathsf{seed}} \oplus \mathsf{K}^A_{\mathsf{ENC}}\), recomputes \((\mathsf{pk}^{A'}_e, \mathsf{sk}^{A'}_e) \leftarrow \mathsf{BW\text{-}KEM.EKeyGen}(\mathsf{cpk}_A, \mathsf{seed}'_A)\) with \(\mathsf{pk}^{A'}_e = (\mathbf{t}^{A'}_e, \rho'_A)\), and extracts \(\mathsf{pk}'_A = (\mathbf{t}^{A'}_c - \mathbf{t}^{A'}_e, \rho'_A)\). It verifies the binding between \(\mathsf{id}_A\) and \(\mathsf{pk}'_A\) using \(\mathsf{CA}_{\mathsf{Verf}}\); if verification fails, it aborts. Otherwise, it sets \(\mathsf{c}^B_{\mathsf{seed}} \leftarrow \mathsf{K}^B_{\mathsf{ENC}} \oplus \mathsf{seed}_B\), accepts \(\mathsf{K}_{\mathsf{SESSION}}\), and sends \((\mathsf{id}_B, \mathsf{c}^B_{\mathsf{seed}})\) to \(A\).
- *Initiator acceptance.* Upon receiving \((\mathsf{id}_B, \mathsf{c}^B_{\mathsf{seed}})\), the initiator recovers \(\mathsf{seed}'_B \leftarrow \mathsf{c}^B_{\mathsf{seed}} \oplus \mathsf{K}^B_{\mathsf{ENC}}\), recomputes \((\mathsf{pk}^{B'}_e, \mathsf{sk}^{B'}_e) \leftarrow \mathsf{BW\text{-}KEM.EKeyGen}(\mathsf{cpk}_B, \mathsf{seed}'_B)\) with \(\mathsf{pk}^{B'}_e = (\mathbf{t}^{B'}_e, \rho'_B)\), and extracts \(\mathsf{pk}'_B = (\mathbf{t}^{B'}_c - \mathbf{t}^{B'}_e, \rho'_B)\). It verifies the binding between \(\mathsf{id}_B\) and \(\mathsf{pk}'_B\) using \(\mathsf{CA}_{\mathsf{Verf}}\). If verification succeeds, it accepts \(\mathsf{K}_{\mathsf{SESSION}}\); otherwise, it aborts.

### 2.3 pUAKE-BW

The pUAKE-BW protocol is a three-round authenticated key exchange protocol that provides initiator-only authentication in the post-id setting. It is constructed from a single invocation of BW-KEM and a pseudorandom generator PRG. The pseudorandom generator outputs the session key together with a seed-protection key, which is used directly as an XOR mask for the initiator's ephemeral key-generation seed. The protocol flow is depicted in Fig. 4 and proceeds as follows.

**Fig. 4.** The pUAKE-BW protocol constructed from BW-KEM.

> **[Figure description]** Message-flow diagram with two columns. Left column header: Initiator \((\mathsf{pk}_A = (\mathbf{t}_A, \rho_A), \mathsf{sk}_A = (\mathbf{s}_A, z_A), \mathsf{id}_A)\). Right column header: Responder \((\mathsf{id}_B)\).
>
> Initiator, step 1:
>
> \(\mathsf{seed}_A \leftarrow\!\!\$\ \{0,1\}^{\lambda}\) \
> \((\mathsf{pk}^A_e = (\mathbf{t}^A_e, \rho_A), \mathsf{sk}^A_e = \mathbf{s}^A_e)\) \
> &emsp;\(\leftarrow \mathsf{BW\text{-}KEM.EKeyGen}(\mathsf{pk}_A, \mathsf{seed}_A)\) \
> \(\mathbf{t}^A_c \leftarrow \mathbf{t}_A + \mathbf{t}^A_e,\ \mathsf{cpk}_A \leftarrow (\mathbf{t}^A_c, \rho_A)\) \
> \(\mathsf{csk}_A \leftarrow (\mathbf{s}_A + \mathbf{s}^A_e, z_A)\)
>
> Message 1: Initiator \(\to\) Responder: \(\mathsf{cpk}_A\).
>
> Responder, step 1:
>
> **Parse** \(\mathsf{cpk}_A := (\mathbf{t}^{A'}_c, \rho'_A)\) \
> \((\mathsf{ct}_A, \mathsf{K}_A) \leftarrow\!\!\$\ \mathsf{BW\text{-}KEM.Encaps}(\mathsf{cpk}_A)\)
>
> Message 2: Responder \(\to\) Initiator: \(\mathsf{ct}_A\).
>
> Initiator, step 2:
>
> \(\mathsf{K}'_A \leftarrow \mathsf{BW\text{-}KEM.Decaps}(\mathsf{csk}_A, \mathsf{ct}_A)\) \
> **if** \(\mathsf{K}'_A = \perp\) : **abort** \
> \((\mathsf{K}_{\mathsf{SESSION}}, \mathsf{K}^A_{\mathsf{ENC}}) \leftarrow \mathsf{PRG}(\mathsf{K}'_A)\) \
> \(\mathsf{c}^A_{\mathsf{seed}} \leftarrow \mathsf{K}^A_{\mathsf{ENC}} \oplus \mathsf{seed}_A\) \
> **accept** \(\mathsf{K}_{\mathsf{SESSION}}\)
>
> Message 3: Initiator \(\to\) Responder: \((\mathsf{id}_A, \mathsf{c}^A_{\mathsf{seed}})\).
>
> Responder, step 2:
>
> \((\mathsf{K}_{\mathsf{SESSION}}, \mathsf{K}^A_{\mathsf{ENC}}) \leftarrow \mathsf{PRG}(\mathsf{K}_A)\) \
> \(\mathsf{seed}'_A \leftarrow \mathsf{c}^A_{\mathsf{seed}} \oplus \mathsf{K}^A_{\mathsf{ENC}}\) \
> \((\mathsf{pk}^{A'}_e = (\mathbf{t}^{A'}_e, \rho'_A), \mathsf{sk}^{A'}_e = \mathbf{s}^{A'}_e)\) \
> &emsp;\(\leftarrow \mathsf{BW\text{-}KEM.EKeyGen}(\mathsf{cpk}_A, \mathsf{seed}'_A)\) \
> \(\mathsf{pk}'_A \leftarrow (\mathbf{t}^{A'}_c - \mathbf{t}^{A'}_e, \rho'_A)\) \
> **if** \(\mathsf{CA}_{\mathsf{Verf}}(\mathsf{id}_A, \mathsf{pk}'_A) \neq 1\) : **abort** \
> **accept** \(\mathsf{K}_{\mathsf{SESSION}}\)

- *Setup.* The setup algorithm takes the security parameter and the BW-KEM parameter set as input, and outputs the public parameters for pUAKE-BW, including the BW-KEM parameters, the pseudorandom generator PRG, and the certification-authority verification algorithm \(\mathsf{CA}_{\mathsf{Verf}}\).
- *Long-term key generation.* For each party \(U\) with a unique identity \(\mathsf{id}_U\), the key-generation algorithm samples a random seed and runs BW-KEM.KeyGen to generate \((\mathsf{pk}_U, \mathsf{sk}_U)\), where \(\mathsf{pk}_U = (\mathbf{t}_U, \rho_U)\) and \(\mathsf{sk}_U = (\mathbf{s}_U, z_U)\). The public key \(\mathsf{pk}_U\) is registered and bound to \(\mathsf{id}_U\) by the certification authority.
- *Round 1 (Initiator \(\to\) Responder).* The initiator \(A\) samples \(\mathsf{seed}_A\) and derives \((\mathsf{pk}^A_e, \mathsf{sk}^A_e) \leftarrow\) BW-KEM.EKeyGen\((\mathsf{pk}_A, \mathsf{seed}_A)\), where \(\mathsf{pk}^A_e = (\mathbf{t}^A_e, \rho_A)\) and \(\mathsf{sk}^A_e = \mathbf{s}^A_e\). It computes \(\mathbf{t}^A_c = \mathbf{t}_A + \mathbf{t}^A_e\), \(\mathsf{cpk}_A = (\mathbf{t}^A_c, \rho_A)\), and \(\mathsf{csk}_A = (\mathbf{s}_A + \mathbf{s}^A_e, z_A)\), and sends \(\mathsf{cpk}_A\) to \(B\).

<!-- PDF page 12 -->

- *Round 2 (Responder \(\to\) Initiator).* Upon receiving \(\mathsf{cpk}_A = (\mathbf{t}^{A'}_c, \rho'_A)\), the responder encapsulates under \(\mathsf{cpk}_A\) to obtain \((\mathsf{ct}_A, \mathsf{K}_A) \leftarrow\!\!\$\ \mathsf{BW\text{-}KEM.Encaps}(\mathsf{cpk}_A)\), and sends \(\mathsf{ct}_A\) to \(A\).
- *Round 3 (Initiator \(\to\) Responder).* Upon receiving \(\mathsf{ct}_A\), the initiator decapsulates it using \(\mathsf{csk}_A\) to obtain \(\mathsf{K}'_A\); if decapsulation fails, it aborts. Otherwise, it derives \((\mathsf{K}_{\mathsf{SESSION}}, \mathsf{K}^A_{\mathsf{ENC}}) \leftarrow \mathsf{PRG}(\mathsf{K}'_A)\), sets \(\mathsf{c}^A_{\mathsf{seed}} \leftarrow \mathsf{K}^A_{\mathsf{ENC}} \oplus \mathsf{seed}_A\), accepts \(\mathsf{K}_{\mathsf{SESSION}}\), and sends \((\mathsf{id}_A, \mathsf{c}^A_{\mathsf{seed}})\) to \(B\).
- *Responder acceptance.* Upon receiving \((\mathsf{id}_A, \mathsf{c}^A_{\mathsf{seed}})\), the responder derives \((\mathsf{K}_{\mathsf{SESSION}}, \mathsf{K}^A_{\mathsf{ENC}}) \leftarrow \mathsf{PRG}(\mathsf{K}_A)\) and recovers \(\mathsf{seed}'_A \leftarrow \mathsf{c}^A_{\mathsf{seed}} \oplus \mathsf{K}^A_{\mathsf{ENC}}\). It then recomputes \((\mathsf{pk}^{A'}_e, \mathsf{sk}^{A'}_e) \leftarrow \mathsf{BW\text{-}KEM.EKeyGen}(\mathsf{cpk}_A, \mathsf{seed}'_A)\), where \(\mathsf{pk}^{A'}_e = (\mathbf{t}^{A'}_e, \rho'_A)\), and extracts \(\mathsf{pk}'_A = (\mathbf{t}^{A'}_c - \mathbf{t}^{A'}_e, \rho'_A)\). It verifies the binding between \(\mathsf{id}_A\) and \(\mathsf{pk}'_A\) using \(\mathsf{CA}_{\mathsf{Verf}}\). If verification succeeds, it accepts \(\mathsf{K}_{\mathsf{SESSION}}\); otherwise, it aborts.

### 2.4 Security Analysis Overview

The security analysis of pUAKE-BW and pMAKE-BW follows the modular approach summarized in Fig. 5. Both submitted protocols are obtained by instantiating the general pUAKE and pMAKE authenticated key-exchange frameworks with AFS-KEM-BW. Subsection 2.5 provides the main technical intuition behind the security arguments, while this subsection summarizes the overall structure of the security analysis. Accordingly, the analysis proceeds in three layers.

First, we prove that the underlying AFS-PKE-BW construction satisfies the required CPA-level security notions under the MLWE assumption, namely IND-ECPA, IND-SCPA, and IND-LCK-SCPA. These notions for AFS-PKE are defined in Section 6. The analysis of the AFS-PKE-BW instantiation from BW-PKE is given in Section 7.

Second, we apply the \(\mathsf{FO}_{\mathsf{AFS}}\) transform to lift AFS-PKE security from the CPA level to the CCA level. Concretely, from IND-ECPA, IND-SCPA, and IND-LCK-SCPA security of the underlying AFS-PKE, the transform yields IND-ECPA, IND-SCCA, and IND-LCK-SCCA security of the resulting AFS-KEM in the ROM and QROM. This analysis is given in Section 6.

Third, we recall the general AKE frameworks pUAKE and pMAKE built from an IND-ECPA, IND-SCCA, and IND-LCK-SCCA secure AFS-KEM, and analyze their key secrecy, match soundness, and explicit authentication in the post-eCK-PFS model. The post-eCK-PFS model is recalled in Section 8. The security analysis of pMAKE is given in Section 9, while the corresponding analysis of pUAKE is given in Sections 11 and 10. In particular, the key-secrecy analyses are carried out in both the ROM and the QROM.

**Fig. 5.** Overview of the modular security analysis. Dashed edges indicate concrete instantiations of the generic primitive.

> **[Figure description]** Left-to-right flow diagram. MLWE \(\to\) (solid arrow) AFS-PKE-BW [Sec. 7] \(\dashrightarrow\) (dashed edge) CPA AFS-PKE [Sec. 6.2] \(\to\) (solid arrow labeled \(\mathsf{FO}_{\mathsf{AFS}}\) [Sec. 6.3]) CCA AFS-KEM [Sec. 6.1]. From CCA AFS-KEM two solid arrows: one to pUAKE-BW [Sec. 10], one to pMAKE-BW [Sec. 9, 11].

**Remark 2.1 (Use of public-key identifiers in the concrete instantiation).** The \(\mathsf{FO}_{\mathsf{AFS}}\) transform used in the generic security proof and the transform used in the concrete AFS-KEM-BW instantiation differ only in a minor syntactic detail. In the generic description, the composite public key \(\mathsf{cpk}\) is included in the inputs to the random oracles. In the concrete BW-KEM-based instantiation, this public-key input is represented by a deterministic public-key identifier \(\mathsf{ID}(\mathsf{pk})\).

This difference does not affect the security proof. The public-key input in the random-oracle calls is used only as public domain separation, namely to separate random-oracle domains associated with different public keys. Therefore, every random-oracle input involving \(\mathsf{cpk}\) in the generic proof can be replaced by the corresponding input involving \(\mathsf{ID}(\mathsf{cpk})\) in the concrete instantiation. The only required change is to replace the min-entropy assumption on \(\mathsf{cpk}\) in Theorem 6.9 by the corresponding min-entropy assumption on \(\mathsf{ID}(\mathsf{cpk})\).

<!-- PDF page 13 -->

### 2.5 Technical Overview and Security Rationale

In this section, we focus on the unilateral authentication protocol pUAKE and its concrete instantiation pUAKE-BW to illustrate our core techniques. The extension to the mutually authenticated protocol pMAKE and its concrete instantiation pMAKE-BW follows naturally by composing two instances of unilateral authentication.

**Fig. 6.** The \(\mathsf{UAKE}_{\mathsf{2KEM}}\) and \(\mathsf{NaiveUAKE}_{\mathsf{AFS\text{-}KEM}}\) protocols. Elements shown in solid box appear only in \(\mathsf{UAKE}_{\mathsf{2KEM}}\), while those in dashed box appear only in \(\mathsf{NaiveUAKE}_{\mathsf{AFS\text{-}KEM}}\). For simplicity, the MAC computation is omitted. In particular, the authentication tag \(\mathsf{tag}_{\mathsf{MAC}}\) is computed as \(\mathsf{MAC}(\mathsf{K}_{\mathsf{MAC}}, \mathsf{m})\), where \(\mathsf{m}\) is derived from the entire transcript up to this point.

> **[Figure description]** Message-flow diagram. Left column header: Initiator \((\mathsf{pk}_A, \mathsf{sk}_A, \mathsf{id}_A)\). Right column header: Responder \((\mathsf{id}_B)\). The upper part is enclosed in a solid box (elements appearing only in \(\mathsf{UAKE}_{\mathsf{2KEM}}\)); the middle part is enclosed in a dashed box (elements appearing only in \(\mathsf{NaiveUAKE}_{\mathsf{AFS\text{-}KEM}}\)); the last message and the final lines lie outside both boxes.
>
> Solid box, Initiator:
>
> \((\mathsf{pk}_e, \mathsf{sk}_e) \leftarrow\!\!\$\ \mathsf{KeyGen}_e(1^{\lambda})\)
>
> Message: Initiator \(\to\) Responder: \((\mathsf{pk}_e,\ \mathsf{pk}_A)\).
>
> Solid box, Responder:
>
> \((\mathsf{ct}_e, \mathsf{K}_e) \leftarrow\!\!\$\ \mathsf{Encaps}_e(\mathsf{pk}_e)\) \
> \((\mathsf{ct}_A, \mathsf{K}_A) \leftarrow\!\!\$\ \mathsf{Encaps}_s(\mathsf{pk}_A)\)
>
> Message: Responder \(\to\) Initiator: \((\mathsf{ct}_e,\ \mathsf{ct}_A)\).
>
> Solid box, Responder: \((\mathsf{K}_{\mathsf{SESSION}}, \mathsf{K}_{\mathsf{MAC}}) \leftarrow \mathsf{PRF}(\mathsf{K}_e, \mathsf{K}_A)\)
>
> Solid box, Initiator:
>
> \(\mathsf{K}'_e \leftarrow \mathsf{Decaps}_e(\mathsf{sk}_e, \mathsf{ct}_e)\) \
> \(\mathsf{K}'_A \leftarrow \mathsf{Decaps}_s(\mathsf{sk}_A, \mathsf{ct}_A)\) \
> **if** \(\mathsf{K}'_e = \perp\) or \(\mathsf{K}'_A = \perp\) : **abort** \
> \((\mathsf{K}_{\mathsf{SESSION}}, \mathsf{K}_{\mathsf{MAC}}) \leftarrow \mathsf{PRF}(\mathsf{K}'_e, \mathsf{K}'_A)\)
>
> Dashed box, Initiator:
>
> \(\mathsf{seed}_A \leftarrow\!\!\$\ \{0,1\}^{\lambda}\) \
> \((\mathsf{pk}^A_e, \mathsf{sk}^A_e) \leftarrow \mathsf{EKeyGen}(\mathsf{pk}_A, \mathsf{seed}_A)\) \
> \((\mathsf{cpk}_A, \mathsf{csk}_A) \leftarrow \mathsf{CombK}(\mathsf{pk}_A, \mathsf{sk}_A, \mathsf{pk}^A_e, \mathsf{sk}^A_e)\)
>
> Message: Initiator \(\to\) Responder: \((\mathsf{cpk}_A,\ \mathsf{pk}_A)\).
>
> Dashed box, Responder:
>
> \((\mathsf{ct}_A, \mathsf{K}_A) \leftarrow\!\!\$\ \mathsf{Encaps}_{\mathsf{AFS}}(\mathsf{cpk}_A)\) \
> \((\mathsf{K}_{\mathsf{SESSION}}, \mathsf{K}_{\mathsf{MAC}}) \leftarrow \mathsf{PRG}(\mathsf{K}_A)\)
>
> Message: Responder \(\to\) Initiator: \(\mathsf{ct}_A\).
>
> Dashed box, Initiator:
>
> \(\mathsf{K}'_A \leftarrow \mathsf{Decaps}_{\mathsf{AFS}}(\mathsf{csk}_A, \mathsf{ct}_A)\) \
> **if** \(\mathsf{K}'_A = \perp\) : **abort** \
> \((\mathsf{K}_{\mathsf{SESSION}}, \mathsf{K}_{\mathsf{MAC}}) \leftarrow \mathsf{PRG}(\mathsf{K}'_A)\)
>
> Outside the boxes, Initiator: **accept** \(\mathsf{K}_{\mathsf{SESSION}}\)
>
> Message: Initiator \(\to\) Responder: \((\mathsf{id}_A,\ \mathsf{tag}_{\mathsf{MAC}})\).
>
> Outside the boxes, Responder:
>
> **if** \(\mathsf{CA}_{\mathsf{Verf}}(\mathsf{id}_A, \mathsf{pk}_A) \neq 1\) **or** \
> \(\mathsf{MAC}_{\mathsf{Verf}}(\mathsf{K}_{\mathsf{MAC}}, \mathsf{m}, \mathsf{tag}_{\mathsf{MAC}}) \neq 1\) : **abort** \
> **accept** \(\mathsf{K}_{\mathsf{SESSION}}\)

**Extending Prior Unilaterally Authenticated AKEs to the Post-ID Setting.** We briefly recall the standard AKE constructions based on the parallel-KEM paradigm [FSXY12, FSXY13, HKSU20] and explain how it can be adapted to construct unilaterally authenticated AKEs in the post-id setting. In line with most existing AKE constructions, we assume the existence of a trusted certification authority (CA) equipped with a verification algorithm \(\mathsf{CA}_{\mathsf{Verf}}(\mathsf{id}_A, \mathsf{pk}_A)\), which returns 1 if and only if \(\mathsf{pk}_A\) is a valid public key certified for identity \(\mathsf{id}_A\). Then, one can construct a PFS-secure, initiator-authenticated AKE, denoted by \(\mathsf{UAKE}_{\mathsf{2KEM}}\), as illustrated in Fig. 6, in which unilateral authentication and PFS<sup>6</sup> are achieved via two independent KEM instances, \(\mathsf{KEM}_e\) and \(\mathsf{KEM}_s\), executed in parallel. In particular, the responder authenticates the initiator by verifying that \(\mathsf{CA}_{\mathsf{Verf}}(\mathsf{id}_A, \mathsf{pk}_A) = 1\) and that the received MAC tag is valid. When both KEM instances are instantiated with BW-KEM, the techniques of [BCL<sup>+</sup>26,HKNW25b] allow reusing the dominant encapsulation component \(\mathbf{u}\) in \(\mathsf{ct}_A\) and \(\mathsf{ct}_e\), thereby further reducing the overall communication bandwidth under the Hint-MLWE assumption.

**Main Technique I: Authenticated Forward-Secure KEM.** The central design principle of our AKE construction is to ensure that the KEM public key itself inherently provides authentication and forward secrecy. Motivated by this goal, we introduce a new cryptographic primitive called the *Authenticated Forward-Secure KEM* (AFS-KEM). An AFS-KEM combines a long-term static key pair with an ephemeral key pair into a single composite key pair \((\mathsf{spk}, \mathsf{csk})\) via \(\mathsf{CombK}\), which is then used directly by the \(\mathsf{Encaps}_{\mathsf{AFS}}\) and \(\mathsf{Decaps}_{\mathsf{AFS}}\) algorithms. Intuitively, the static component enforces authentication, while the ephemeral component guarantees forward secrecy of the derived KEM key.

We further define a family of security notions for AFS-KEM, including IND-ECPA, IND-SCCA, and IND-LCK-SCCA. The prefix E (resp. S) denotes that security relies on the secrecy of the ephemeral (resp.

<sup>6</sup> Perfect forward secrecy (PFS) ensures that a session key remains secure even if the long-term secrets used in its derivation are compromised after the session completes.

<!-- PDF page 14 -->

static) key component, while allowing compromise of the static (resp. ephemeral) component. The LCK prefix captures whether the composite public key is honestly generated or adversarially malformed, and CPA/CCA specify the availability of a decapsulation oracle. To construct the desired CCA-secure AFS-KEMs, we introduce Authenticated Forward-Secure Public-Key Encryption (AFS-PKE), together with its associated CPA security notions, analogous to those for AFS-KEM. We then propose a Fujisaki–Okamoto (FO) transform [FO99, FO13, HHK17] \(\mathsf{FO}_{\mathsf{AFS}}\), which upgrades CPA-secure AFS-PKE into a desired CCA-secure AFS-KEM. Once the appropriate security definition for AFS-PKE is established, the FO transform can be applied in a natural and modular way. The resulting security analysis for \(\mathsf{FO}_{\mathsf{AFS}}\) closely follows that of standard FO-based KEM constructions [JZC<sup>+</sup>18, JZM19, BHH<sup>+</sup>19, AHU19, DHK<sup>+</sup>21].

To illustrate the intuition underlying the AFS-KEM construction, consider a simple instantiation based on BW-KEM.<sup>7</sup> Let \(\mathbf{u}_s = \mathbf{A}\mathbf{s}_s + \mathbf{e}_s\) and \(\mathbf{u}_e = \mathbf{A}\mathbf{s}_e + \mathbf{e}_e\) denote the static and ephemeral BW-KEM public keys, respectively, with corresponding secret keys \(\mathbf{s}_s, \mathbf{s}_e\) and error vectors \(\mathbf{e}_s, \mathbf{e}_e\). The pairs \((\mathbf{s}_s, \mathbf{e}_s) = \mathsf{H}(\mathsf{seed}_s)\) and \((\mathbf{s}_e, \mathbf{e}_e) = \mathsf{H}(\mathsf{seed}_e)\) are derived from two independent uniformly random \(\lambda\)-bit seeds via a hash function \(\mathsf{H}\). We define the \(\mathsf{CombK}\) algorithm as component-wise addition. Specifically, the composite public and secret keys are computed as \(\mathsf{cpk} := \mathbf{u}_s + \mathbf{u}_e\)<sup>8</sup> and \(\mathsf{csk} := \mathbf{s}_s + \mathbf{s}_e\). Notably, the resulting composite key pair \((\mathsf{cpk}, \mathsf{csk})\) constitutes a valid BW-KEM-style key pair. Therefore, the encapsulation and decapsulation algorithms \(\mathsf{Encaps}_{\mathsf{AFS}}\) and \(\mathsf{Decaps}_{\mathsf{AFS}}\) are defined identically to the standard BW-KEM encapsulation and decapsulation procedures.

Throughout the following analysis, we assume for simplicity that AFS-KEM is instantiated from BW-KEM as described above.

**Naive Designs Based on AFS-KEM Are Insecure.** A natural first attempt to construct a unilaterally authenticated AKE from AFS-KEM is illustrated in Fig. 6, which we denote by \(\mathsf{NaiveUAKE}_{\mathsf{AFS\text{-}KEM}}\). In this design, the initiator sends a composite public key \(\mathsf{cpk}_A\), derived from its long-term public key \(\mathsf{pk}_A\) and an ephemeral public key \(\mathsf{pk}^A_e\). Notably, \(\mathsf{pk}^A_e\) is deterministically generated from an ephemeral seed \(\mathsf{seed}_A\) via a hash function \(\mathsf{H}\). The responder then computes a ciphertext \((\mathsf{ct}_A, \mathsf{K}_A) \leftarrow\!\!\$\ \mathsf{Encaps}_{\mathsf{AFS}}(\mathsf{cpk}_A)\) and derives the session key from the encapsulated key \(\mathsf{K}_A\). To enable verification of the initiator's identity, the initiator additionally transmits its long-term public key \(\mathsf{pk}_A\). Since \(\mathsf{cpk}_A = \mathsf{pk}_A + \mathsf{pk}^A_e\), as illustrated by our BW-KEM–based instantiation, the initiator may equivalently transmit either \((\mathsf{cpk}_A, \mathsf{pk}^A_e)\) or \((\mathsf{pk}_A, \mathsf{pk}^A_e)\) to its peer.

However, the above construction is insecure. The fundamental issue is that the session key is derived solely from the composite public key \(\mathsf{cpk}_A\), while no mechanism enforces that \(\mathsf{cpk}_A\) is honestly generated. In particular, the adversary may either set \(\mathsf{cpk}_A\) to an adversarially chosen public key for which it knows the corresponding secret key \(\mathsf{csk}_A\), or define a malformed ephemeral public key of the form \(\mathsf{pk}^A_e = -\mathsf{pk}_A + \mathsf{pk}'_e\), where \((\mathsf{pk}'_e, \mathsf{sk}'_e)\) is chosen by the adversary. In both cases, the adversary can directly compute the resulting session key and thereby successfully impersonate the initiator. Moreover, there exists subtle small field attack with the naive construction.

These attacks demonstrate that merely transmitting the components of \(\mathsf{cpk}_A\) is insufficient. Instead, the initiator must additionally provide a *proof*, in some sense, that \(\mathsf{cpk}_A\) is constructed honestly from its long-term and ephemeral public keys. A generic approach to achieving this is to employ zk-SNARKs [GMR89, BCCT12] to prove the correct formation of the composite public key \(\mathsf{cpk}_A\). However, such generic solutions incur prohibitive computational and communication overhead and are therefore unsuitable for post-quantum AKEs.

**Main Technique II: Proving \(\mathsf{cpk}\) via an Encrypted Seed.** Our main observation is that this *proof* need not hide the ephemeral secret \(\mathsf{seed}_A\) from the honest responder, but only from the adversary. Accordingly, we adopt a significantly simpler approach: the initiator directly sends the one-time-pad ciphertext \(\mathsf{K}^A_{\mathsf{ENC}} \oplus \mathsf{seed}_A\) in the third round, as illustrated by our pUAKE construction in Fig. 7.<sup>9</sup> Then,

<sup>7</sup> We omit inessential details such as the auxiliary secret used for implicit rejection in the secret key.

<sup>8</sup> For completeness, \(\mathsf{seed}_{\mathsf{pk}}\) that is used to generate matrix \(\mathbf{A}\) is included as part of the static, ephemeral, and composite public keys. We also omit it here for simplicity.

<sup>9</sup> This idea is conceptually inspired by identity-concealing authenticated key-exchange protocols [YZ10, YZ13, YZ14, Zha16, Zha20, LPWZ21]. In particular, CAKE [Zha16] protects identity privacy by combining static and ephemeral public keys in a non-malleable manner, while subsequent concealed identity-based AKE protocols [Zha20, LPWZ21] hide the identity-bound ephemeral seed and reveal the corresponding binding only through encrypted seed ciphertexts. We observe that encrypting only a short ephemeral seed via a

<!-- PDF page 15 -->

**Fig. 7.** The pUAKE protocol achieves *initiator-only authentication*.

> **[Figure description]** Message-flow diagram. Left column header: Initiator \((\mathsf{pk}_A, \mathsf{sk}_A, \mathsf{id}_A)\). Right column header: Responder \((\mathsf{id}_B)\).
>
> Initiator, step 1:
>
> \(\mathsf{seed}_A \leftarrow\!\!\$\ \{0,1\}^{\lambda}\) \
> \((\mathsf{pk}^A_e, \mathsf{sk}^A_e) \leftarrow \mathsf{EKeyGen}(\mathsf{pk}_A, \mathsf{seed}_A)\) \
> \((\mathsf{cpk}_A, \mathsf{csk}_A) \leftarrow \mathsf{CombK}(\mathsf{pk}_A, \mathsf{sk}_A, \mathsf{pk}^A_e, \mathsf{sk}^A_e)\)
>
> Message 1: Initiator \(\to\) Responder: \(\mathsf{cpk}_A\).
>
> Responder, step 1: \((\mathsf{ct}_A, \mathsf{K}_A) \leftarrow\!\!\$\ \mathsf{Encaps}_{\mathsf{AFS}}(\mathsf{cpk}_A)\)
>
> Message 2: Responder \(\to\) Initiator: \(\mathsf{ct}_A\).
>
> Initiator, step 2:
>
> \(\mathsf{K}'_A \leftarrow \mathsf{Decaps}_{\mathsf{AFS}}(\mathsf{csk}_A, \mathsf{ct}_A)\) \
> **if** \(\mathsf{K}'_A = \perp\) : **abort** \
> \((\mathsf{K}_{\mathsf{SESSION}}, \mathsf{K}^A_{\mathsf{ENC}}) \leftarrow \mathsf{PRG}(\mathsf{K}'_A)\) \
> \(\mathsf{c}^A_{\mathsf{seed}} \leftarrow \mathsf{K}^A_{\mathsf{ENC}} \oplus \mathsf{seed}_A\) \
> **accept** \(\mathsf{K}_{\mathsf{SESSION}}\)
>
> Message 3: Initiator \(\to\) Responder: \((\mathsf{id}_A, \mathsf{c}^A_{\mathsf{seed}})\).
>
> Responder, step 2:
>
> \((\mathsf{K}_{\mathsf{SESSION}}, \mathsf{K}^A_{\mathsf{ENC}}) \leftarrow \mathsf{PRG}(\mathsf{K}_A)\) \
> \(\mathsf{seed}'_A \leftarrow \mathsf{K}^A_{\mathsf{ENC}} \oplus \mathsf{c}^A_{\mathsf{seed}}\) \
> \((\mathsf{pk}^{A'}_e, \mathsf{sk}^{A'}_e) \leftarrow \mathsf{EKeyGen}_{\mathsf{c}}(\mathsf{cpk}_A, \mathsf{seed}'_A)\) \
> \(\mathsf{pk}'_A \leftarrow \mathsf{ExtractPK}(\mathsf{cpk}_A, \mathsf{pk}^{A'}_e)\) \
> **if** \(\mathsf{CA}_{\mathsf{Verf}}(\mathsf{id}_A, \mathsf{pk}'_A) \neq 1\) : **abort** \
> **accept** \(\mathsf{K}_{\mathsf{SESSION}}\)

the responder can locally reconstruct \(\mathsf{pk}'_A\) from the composite public key \(\mathsf{cpk}_A\) and the decrypted seed \(\mathsf{seed}_A\), and then verify the initiator's identity by checking \(\mathsf{CA}_{\mathsf{Verf}}(\mathsf{id}_A, \mathsf{pk}'_A)\). If this verification succeeds, the responder is assured that \(\mathsf{cpk}_A = \mathsf{pk}'_A + \mathsf{pk}^A_e\), where \(\mathsf{pk}^A_e = \mathsf{EKeyGen}(\mathsf{cpk}_A, \mathsf{seed}_A)\). Moreover, this mechanism allows the initiator to omit explicitly transmitting its long-term public key \(\mathsf{pk}_A\), while the resulting one-time-pad ciphertext acts like a MAC: any modification causes the \(\mathsf{seed}_A\) verification to fail except with negligible probability, thereby providing explicit authentication.

One can readily verify that the above attacks no longer apply to pUAKE. Specifically, when modeling the hash function \(\mathsf{H}\) as a random oracle, any adversary that does not know the long-term secret key \(\mathsf{sk}_A\) and outputs a malicious composite public key \(\mathsf{cpk}_A\) for which it knows the corresponding \(\mathsf{csk}_A\) cannot find a seed \(\mathsf{seed}_e\) satisfying \((\mathbf{s}_e, \mathbf{e}_e) = \mathsf{H}(\mathsf{seed}_e)\) and \(\mathbf{A}\mathbf{s}_e + \mathbf{e}_e = \mathsf{cpk}_A - \mathsf{pk}_A\) except with negligible probability.

We next analyze the security of the pUAKE protocol by focusing on two key attack scenarios that capture the main technical challenges.

**Forward Secrecy against a Passive Adversary.** We consider a passive adversary that later corrupts the initiator \(A\)'s long-term secret key and attempts to compromise a previously established session \(\pi\) of initiator \(A\). In this setting, security relies on the secrecy of the ephemeral seed \(\mathsf{seed}_A\) in \(\pi\), and a first attempt is to directly show that the derived KEM key \(\mathsf{K}_A\) in \(\pi\) and, by the security of PRG, the resulting session key remain computationally indistinguishable from uniform random for the adversary. However, we cannot directly replace \(\mathsf{K}_A\) with a uniformly random key by relying on the IND-ECPA security of AFS-KEM. The reason is that the adversary observes a ciphertext encrypting \(\mathsf{seed}_A\) under a symmetric key derived from \(\mathsf{K}_A\). Consequently, the reduction in attacking IND-ECPA must simulate the encryption without knowing \(\mathsf{seed}_A\), thereby introducing a key dependency<sup>10</sup>.

To circumvent this key dependency obstacle, we model the pseudorandom generator PRG as a random oracle \(\mathsf{G}\) and derive the session and encryption keys as \((\mathsf{K}_{\mathsf{SESSION}}, \mathsf{K}^A_{\mathsf{ENC}}) = \mathsf{G}(\mathsf{K}_A)\). We first replace \((\mathsf{K}_{\mathsf{SESSION}}, \mathsf{K}^A_{\mathsf{ENC}})\) with uniformly random keys, which is indistinguishable to the adversary unless it queries the random oracle at the point \(\mathsf{K}_A\). We denote this bad event as \(\mathsf{QUERY}\). Conditioned on \(\neg\mathsf{QUERY}\), the session key is already uniformly random from the adversary's view. It therefore suffices to bound the probability of \(\mathsf{QUERY}\). To this end, we rely on the perfect secrecy of the one-time-pad to replace the ciphertext \(\mathsf{c}^A_{\mathsf{seed}}\) with an encryption of an independent random seed \(\hat{\mathsf{c}}^A_{\mathsf{seed}} = \mathsf{K}^A_{\mathsf{ENC}} \oplus \widehat{\mathsf{seed}}_A\), where \(\widehat{\mathsf{seed}}_A \leftarrow\!\!\$\ \{0,1\}^{\lambda}\). This step eliminates the circular dependency, since the encrypted message is now independent of \(\mathsf{seed}_A\). We can then invoke the IND-ECPA security of AFS-KEM to replace \(\mathsf{K}_A\)

one-time pad is sufficient for our construction and is much more compact than encrypting the corresponding expanded public-key material, which is particularly valuable in the post-quantum setting.

<sup>10</sup> Key-dependent message (KDM) security, also known as circular security, was first formalized in [BRS02] and is a standard assumption in most fully homomorphic encryption (FHE) constructions. As shown in [BRS02], KDM security can be achieved for public-key encryption schemes in the ROM.

<!-- PDF page 16 -->

with a uniformly random value, which implies that the probability of \(\mathsf{QUERY}\) is negligible. Moreover, we lift the above ROM argument to the QROM using the semi-classical oracle techniques of [AHU19].

**Impersonation Resistance against an Adaptive Adversary.** In this case, the adversary attempts to impersonate a party \(A\) without knowing its long-term secret key \(\mathsf{sk}_A\). Let \(\pi\) denote the responder session targeted by the adversary and no honest peer session of \(A\) exists. Our analysis proceeds as follows. We first rely on the IND-LCK-SCCA security of AFS-KEM to replace the KEM key \(\mathsf{K}_A\) in session \(\pi\) with a uniformly random value. Consequently, by the pseudorandomness of the PRG, the derived encryption key \(\mathsf{K}^A_{\mathsf{ENC}}\) is also indistinguishable from a uniformly random key to the adversary. As a result, the recovered seed \(\mathsf{seed}'_A = \mathsf{K}^A_{\mathsf{ENC}} \oplus \mathsf{c}^A_{\mathsf{seed}}\) computed by \(\pi\) is uniformly random from the adversary's view, where \(\mathsf{c}^A_{\mathsf{seed}}\) is chosen by the adversary. Consequently, the public key \(\mathsf{pk}^{A'}_e\) derived from the uniformly random \(\mathsf{seed}'_A\) satisfies \(\mathsf{pk}^{A'}_e = \mathsf{cpk}_A - \mathsf{pk}_A\) only with negligible probability, and thus the adversary cannot successfully impersonate party \(A\).

In particular, the security notion IND-LCK-SCCA for AFS-KEM defined in Fig. 8 is tailored to the analysis setting considered here. In the IND-LCK-SCCA game, the adversary first outputs a composite public key \(\mathsf{cpk}\) given an honestly generated static public key \(\mathsf{pk}_s\) and access to a decapsulation oracle. The challenger computes \((\mathsf{ct}, \mathsf{K}_0) \leftarrow\!\!\$\ \mathsf{Encaps}_{\mathsf{AFS}}(\mathsf{cpk})\), chooses an independent key \(\mathsf{K}_1 \leftarrow\!\!\$\ \mathcal{K}\) and a challenge bit \(b \leftarrow\!\!\$\ \{0,1\}\), and returns \((\mathsf{ct}, \mathsf{K}_b)\) to the adversary. The adversary succeeds if it outputs a seed \(\mathsf{seed}_A\) such that \(\mathsf{cpk} = \mathsf{pk}_s + \mathsf{pk}_e\), where \((\mathsf{pk}_e, \mathsf{sk}_e) \leftarrow \mathsf{EKeyGen}(\mathsf{cpk}, \mathsf{seed}_A)\), and correctly guesses the challenge bit \(b\). Therefore, the IND-LCK-SCCA security for AFS-KEM allows us to replace the session key \(\mathsf{K}_A\) in \(\pi\) with a uniformly random KEM key.

To show that AFS-KEM-BW achieves IND-LCK-SCCA security, it suffices to prove that the underlying AFS-PKE-BW scheme satisfies IND-LCK-SCPA security, depicted in Fig. 10, which is the CPA analogue of IND-LCK-SCCA in the PKE setting.

In the IND-LCK-SCPA security analysis for AFS-PKE-BW, we model \(\mathsf{H}\) as a random oracle and assume that the adversary queries \(\mathsf{H}(\mathsf{seed})\) just before outputting \(\mathsf{seed}\), since this does not change its advantage. We first replace \(\mathsf{pk}_s\) with a uniformly random value under the MLWE assumption. We then aim to replace the challenge ciphertext \(\mathsf{ct}^*_b\) with a uniformly random value via an MLWE hybrid argument, where \(\mathsf{ct}^*_b\) constitutes an MLWE sample relative to \((\mathbf{A} \parallel \mathsf{cpk})\). However, performing this reduction requires embedding the MLWE instance into \(\mathsf{cpk}\), which is chosen by the adversary. In particular, we have \(\mathsf{cpk} = \mathsf{pk}_s + \mathbf{A}\mathbf{s}_e + \mathbf{e}_e\), where \(\mathsf{H}(\widehat{\mathsf{seed}}) = (\mathbf{s}_e, \mathbf{e}_e)\) for some \(\widehat{\mathsf{seed}}\) queried by the adversary. To overcome this, the reduction guesses the corresponding \(\widehat{\mathsf{seed}}\) among the adversary's random-oracle queries and assumes that this is the first query on \(\widehat{\mathsf{seed}}\). Conditioned on this guess being correct, which occurs with probability \(1/q_{\mathsf{H}}\), the reduction can correctly embed the MLWE challenge, and the standard MLWE hybrid argument applies. In the QROM, this guessing argument can be justified using the measure-and-reprogram technique [DFMS19, DFM20].

**Analysis in the Post-eCK-PFS Security Model.** We provide only a high-level intuition for the security of pUAKE, while the formal analysis additionally relies on carefully defined binding properties of AFS-KEM [CDM24]. The analysis of pMAKE follows the same overall structure but achieves stronger guarantees due to mutual authentication, in which both parties contribute static and ephemeral key material. We analyze both pUAKE and pMAKE in the post-eCK-PFS security model, which extends the classical eCK-PFS model [CF12] to the post-id setting. We further refine explicit authentication into Init-explicit and Resp-explicit notions: both pUAKE and pMAKE achieve Init-explicit authentication, whereas only pMAKE provides Resp-explicit authentication.

### 2.6 Parameter Selection.

We provide two families of parameter sets for instantiating AFS-KEM. The first family is the BW-KEM-based instantiation, denoted AFS-KEM-BW, which is used for the submitted protocols pMAKE-BW and pUAKE-BW. This is our primary recommendation.

The second family is the ML-KEM-based instantiation, denoted AFS-KEM-ML, and is provided as an alternative instantiation for comparison and compatibility with ML-KEM. It leads to variants such as pMAKE-ML and pUAKE-ML.

Both instantiations follow the same overall AFS construction logic: the long-term and ephemeral key material are combined to obtain a composite public key \(\mathsf{cpk}\) and the corresponding composite

<!-- PDF page 17 -->

secret key \(\mathsf{csk}\). Encapsulation uses \(\mathsf{cpk}\) with the underlying KEM encapsulation procedure, while decapsulation uses \(\mathsf{csk}\) with the corresponding decapsulation procedure, with only the instantiation-specific adaptations to encoding and parameter selection.

**Primary BW-KEM-based parameter sets.** We provide two groups of parameter sets for AFS-KEM-BW, as shown in Table 1. The first group consists of base parameter sets, which directly inherit the submitted BW-KEM parameters. The second group consists of strengthened parameter sets, which increase the compression parameters to further reduce the decryption-failure probability at the cost of larger ciphertexts. Table 1 reports the main parameters, the security parameter \(\lambda\), the public-key size \(\lvert\mathsf{pk}\rvert\), ciphertext size \(\lvert\mathsf{ct}\rvert\), total bandwidth \(\lvert\mathsf{pk}\rvert + \lvert\mathsf{ct}\rvert\), and shared key size \(\lvert\mathsf{K}\rvert\) in bytes. Here, \(k\) denotes the module rank, and \(\lambda\) denotes the bit length of seeds and KEM key strings. The column "(sec.c, sec.q)" gives the estimated classical and quantum security levels. For all parameter sets below, \(\lvert\mathsf{K}\rvert = \lambda/8\). In particular, the quantities \(\delta\) and \(\delta_{\mathsf{AFS}}\) denote the decryption-failure probabilities of the underlying BW-KEM and the corresponding AFS-KEM-BW instantiation, respectively. The gap between them arises because \(\delta\) is measured for the underlying BW-KEM with a standard key pair, whereas \(\delta_{\mathsf{AFS}}\) accounts for decapsulation under the composite key material of AFS-KEM-BW, where long-term and ephemeral secret terms are combined and the resulting effective noise is larger.

Table 2 specifies the nested-lattice coding parameters used by PolyEncode and PolyDecode in the BW-KEM-based instantiation. For the lowest security level c128, we use the lower-dimensional Barnes–Wall lattice \(\mathrm{BW}_8(E_8)\) with \(n = 8\) and \(\mu_0 = 4\). For the higher security levels, we use \(\mathrm{BW}_{32}\) with \(n = 32\) and \(\mu_0 = 32\). In both cases, \(\tau = 2\), so the coding lattices are scaled by \(q/4\) and \(\hat{q}/4\) over the encryption and decoding moduli, respectively. These parameters determine the block structure of the encoding and the message space \(\mathcal{M} = \{0,1\}^{\frac{N}{n}\mu_0}\).

**Table 1.** Parameter sets of AFS-KEM-BW for pMAKE-BW and pUAKE-BW.

| Scheme | Lattice | \(N\) | \(q\) | \(k\) | \(\lambda\) | \((\eta_s, \eta_e, \eta_{\mathsf{ct}})\) | \(d_{\mathbf{u}}\) | \(d_v\) | (sec.c, sec.q) | \(\delta\) | \(\delta_{\mathsf{AFS}}\) | \(\lvert\mathsf{pk}\rvert\) | \(\lvert\mathsf{ct}\rvert\) | \(\lvert\mathsf{pk}\rvert + \lvert\mathsf{ct}\rvert\) | \(\lvert\mathsf{K}\rvert\) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **Base parameter sets** | | | | | | | | | | | | | | | |
| AFS-KEM-BW-C128 | \(\mathrm{BW}_8\) | 256 | 3329 | 2 | 128 | \((6, 6, 5)\) | 10 | 4 | \((131, 119)\) | \(2^{-138.14}\) | \(2^{-67.98}\) | 784 | 768 | 1552 | 16 |
| AFS-KEM-BW-C256 | \(\mathrm{BW}_{32}\) | 256 | 3329 | 4 | 256 | \((3, 3, 3)\) | 10 | 5 | \((267, 242)\) | \(2^{-209.94}\) | \(2^{-122.24}\) | 1568 | 1440 | 3008 | 32 |
| AFS-KEM-BW-C384 | \(\mathrm{BW}_{32}\) | 512 | 3329 | 3 | 512 | \((2, 2, 2)\) | 10 | 4 | \((403, 365)\) | \(2^{-216.26}\) | \(2^{-166.17}\) | 2368 | 2176 | 4544 | 64 |
| AFS-KEM-BW-C512 | \(\mathrm{BW}_{32}\) | 512 | 3329 | 4 | 512 | \((2, 2, 2)\) | 10 | 6 | \((556, 504)\) | \(2^{-232.71}\) | \(2^{-124.13}\) | 3136 | 2944 | 6080 | 64 |
| **Strengthened parameter sets** | | | | | | | | | | | | | | | |
| AFS-KEM-BW-C128-s | \(\mathrm{BW}_8\) | 256 | 3329 | 2 | 128 | \((6, 6, 6)\) | 12 | 5 | \((131, 119)\) | \(2^{-171.09}\) | \(2^{-74.44}\) | 784 | 928 | 1712 | 16 |
| AFS-KEM-BW-C256-s | \(\mathrm{BW}_{32}\) | 256 | 3329 | 4 | 256 | \((3, 3, 3)\) | 11 | 6 | \((267, 242)\) | \(2^{-277.92}\) | \(2^{-158.22}\) | 1568 | 1600 | 3168 | 32 |
| AFS-KEM-BW-C384-s | \(\mathrm{BW}_{32}\) | 512 | 3329 | 3 | 512 | \((2, 2, 2)\) | 11 | 5 | \((403, 365)\) | \(2^{-370.79}\) | \(2^{-223.72}\) | 2368 | 2432 | 4800 | 64 |
| AFS-KEM-BW-C512-s | \(\mathrm{BW}_{32}\) | 512 | 3329 | 4 | 512 | \((2, 2, 2)\) | 11 | 7 | \((556, 504)\) | \(2^{-308.56}\) | \(2^{-168.48}\) | 3136 | 3264 | 6400 | 64 |

**Table 2.** Parameters for \(\mathcal{C}_{n,\tau}(\lambda)\).

| SecLev | \(n\) | \(\tau\) | \(\mu_0\) | Coding Lattice | Shaping Lattice |
| --- | --- | --- | --- | --- | --- |
| c128 | 8 | 2 | 4 | \(\mathrm{BW}_8\left(\frac{q}{4}\right), \mathrm{BW}_8\left(\frac{\hat{q}}{4}\right)\) | \(q \cdot \mathbb{G}^4,\ \hat{q} \cdot \mathbb{G}^4\) |
| Others | 32 | 2 | 32 | \(\mathrm{BW}_{32}\left(\frac{q}{4}\right), \mathrm{BW}_{32}\left(\frac{\hat{q}}{4}\right)\) | \(q \cdot \mathbb{G}^{16},\ \hat{q} \cdot \mathbb{G}^{16}\) |

The base parameter sets in Table 1 directly inherit the parameters of the submitted BW-KEM specification, registered in NGCC under proposal number `PKCKEM-297000`, and constitute our primary recommendation. This alignment allows us to use the same parameter sets for BW-KEM and AFS-KEM-BW, and enables pMAKE-BW and pUAKE-BW to be implemented using the standard BW-KEM encapsulation and decapsulation interfaces without modifying the underlying KEM algorithms. Compared with the strengthened variants, the base sets have smaller ciphertexts but larger decryption-failure probabilities. Nevertheless, the resulting error rates remain sufficiently small for practical deployments, as discussed in Subsection 3.2.

<!-- PDF page 18 -->

The strengthened parameter sets keep the same MLWE dimensions, noise parameters, security estimates, and coding-lattice choices as the corresponding base sets, but increase the compression parameters \(d_{\mathbf{u}}\) and \(d_v\). This reduces the decryption-failure probabilities \(\delta\) and \(\delta_{\mathsf{AFS}}\) at the cost of larger ciphertexts. Therefore, the base sets are recommended for standard-compatible deployment of pMAKE-BW and pUAKE-BW, while the strengthened sets provide more conservative alternatives when lower decryption-failure probabilities are desired.

**ML-KEM-based alternative parameter sets.** As an alternative, we also provide parameter sets for AFS-KEM-ML, the ML-KEM-based instantiation of AFS-KEM. These parameter sets are provided for comparison and compatibility with ML-KEM, and lead to variants such as pMAKE-ML and pUAKE-ML. They are not our primary recommendation.

The construction AFS-KEM-ML follows the same AFS construction logic as AFS-KEM-BW: the long-term and ephemeral key material are combined to obtain a composite public key \(\mathsf{cpk}\) and the corresponding composite secret key \(\mathsf{csk}\); encapsulation uses \(\mathsf{cpk}\) with the ML-KEM encapsulation procedure, while decapsulation uses \(\mathsf{csk}\) with the ML-KEM decapsulation procedure, with only the necessary adaptations to encoding and parameter selection.

Directly reusing the original ML-KEM parameter sets does not meet the target security levels considered for the corresponding AFS-KEM-ML instantiations. We therefore select adjusted parameters for AFS-KEM-ML-C128, AFS-KEM-ML-C256, AFS-KEM-ML-C384, and AFS-KEM-ML-C512, as shown in Table 3. Compared to the high noise tolerance exhibited by BW-KEM, the original ML-KEM framework is inherently constrained in its parameter selection for AFS-KEM due to the limited error-correction capability of its direct modulation mechanism. For instance, under ML-KEM's original modulus \(q = 3329\), it is difficult to identify suitable parameters for AFS-KEM-ML with low DFRs.

Table 3 reports the main parameters, the security parameter \(\lambda\), the public-key size \(\lvert\mathsf{pk}\rvert\), ciphertext size \(\lvert\mathsf{ct}\rvert\), total bandwidth \(\lvert\mathsf{pk}\rvert + \lvert\mathsf{ct}\rvert\), and shared-key size \(\lvert\mathsf{K}\rvert\) in bytes. Here, \(k\) denotes the module rank, \(\lambda\) denotes the bit length of the key strings used by the surrounding AFS-KEM interface, the column "(sec.c, sec.q)" indicates the estimated classical and quantum security strengths in bits, and \(\delta_{\mathsf{AFS}}\) denotes the estimated decryption-failure probability of AFS-KEM-ML.

The rows labeled ML-KEM-128, ML-KEM-192, and ML-KEM-256 are included only as reference direct instantiations using the original ML-KEM parameter sets. Their labels refer to the original ML-KEM security categories. Notably, the quantity \(\delta_{\mathsf{AFS}}\) in these rows denotes the estimated decryption-failure probability of AFS-KEM-ML when instantiated with the original ML-KEM parameter sets, rather than the decryption-failure probability of the original ML-KEM schemes themselves.

**Table 3.** Parameter sets of AFS-KEM-ML for pMAKE-ML and pUAKE-ML.

| Scheme | \(N\) | \(q\) | \(k\) | \(\lambda\) | \((\eta_1, \eta_2)\) | \((d_u, d_v)\) | (sec.c, sec.q) | \(\delta_{\mathsf{AFS}}\) | \(\lvert\mathsf{pk}\rvert\) | \(\lvert\mathsf{ct}\rvert\) | \(\lvert\mathsf{pk}\rvert + \lvert\mathsf{ct}\rvert\) | \(\lvert\mathsf{K}\rvert\) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| AFS-KEM-ML-C128 | 256 | 7681 | 3 | 256 | \((2, 2)\) | \((10, 3)\) | \((162, 147)\) | \(2^{-140}\) | 1280 | 1056 | 2336 | 32 |
| AFS-KEM-ML-C256 | 256 | 7681 | 4 | 256 | \((5, 3)\) | \((11, 6)\) | \((257, 233)\) | \(2^{-88}\) | 1696 | 1600 | 3296 | 32 |
| AFS-KEM-ML-C384 | 512 | 7681 | 3 | 512 | \((3, 2)\) | \((11, 5)\) | \((385, 349)\) | \(2^{-129}\) | 2528 | 2432 | 4960 | 64 |
| AFS-KEM-ML-C512 | 512 | 7681 | 4 | 512 | \((3, 3)\) | \((13, 5)\) | \((533, 484)\) | \(2^{-124}\) | 3360 | 3648 | 7008 | 64 |
| ML-KEM-128 | 256 | 3329 | 2 | 256 | \((3, 2)\) | \((10, 4)\) | \((117, 108)\) | \(2^{-71}\) | 800 | 768 | 1568 | 32 |
| ML-KEM-192 | 256 | 3329 | 3 | 256 | \((2, 2)\) | \((10, 4)\) | \((183, 166)\) | \(2^{-84}\) | 1184 | 1088 | 2272 | 32 |
| ML-KEM-256 | 256 | 3329 | 4 | 256 | \((2, 2)\) | \((11, 5)\) | \((256, 232)\) | \(2^{-88}\) | 1568 | 1568 | 3136 | 32 |

### 2.7 Detailed Discussion on Claimed Characteristics

In this subsection, we provide a detailed discussion of the claimed characteristics stated in Section 1.3 for the AFS-KEX-BW algorithm suite, which consists of pMAKE-BW and pUAKE-BW. We follow the same order as in Section 1.3 and explain each characteristic in more detail.

**Compact KEM-Based Authenticated Key Exchange** The pMAKE-BW protocol is a mutually authenticated KEM-based key-exchange protocol with compact communication. It transmits only two

<!-- PDF page 19 -->

**Table 4.** Communication-cost comparison for KEM-based AKE protocols. Panel A covers the submitted AFS-KEX protocols under BW-KEM (primary) and adjusted ML-KEM parameters (alternative). Panel B uses the original standard ML-KEM parameter sets for all ML-KEM-derived columns and includes the Maul-based DUAKE/DAKE protocols as separate baselines. Highlighted columns correspond to the submitted protocol designs.

**Panel A. Submitted AFS-KEX protocols: BW-KEM (primary) and AFS-KEM-ML (alternative)**

| Metric | Sec. | Unilateral Authentication / BWKEM-UAKE | Unilateral Authentication / pUAKE-BW | Unilateral Authentication / pUAKE-BW(s) | Unilateral Authentication / pUAKE-ML | Mutual Authentication / BWKEM-AKE | Mutual Authentication / pMAKE-BW | Mutual Authentication / pMAKE-BW(s) | Mutual Authentication / pMAKE-ML |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **Assumption** | - | MLWE | MLWE | MLWE | MLWE | MLWE | MLWE | MLWE | MLWE |
| **Comm. (B)** | **C128** | 3,120 | 1,568 | 1,728 | 2,368 | 4,688 | 3,136 | 3,456 | 4,736 |
| **Comm. (B)** | **C256** | 6,048 | 3,040 | 3,200 | 3,328 | 9,088 | 6,080 | 6,400 | 6,656 |
| **Comm. (B)** | **C384** | 9,152 | 4,608 | 4,864 | 5,024 | 13,760 | 9,216 | 9,728 | 10,048 |
| **Comm. (B)** | **C512** | 12,224 | 6,144 | 6,464 | 7,072 | 18,368 | 12,288 | 12,928 | 14,144 |

**Panel B. Unmodified ML-KEM parameter sets and Maul baselines**

| Metric | Sec. | Unilateral Authentication / MLKEM-UAKE | Unilateral Authentication / DUAKE | Unilateral Authentication / pUAKE-ML | Mutual Authentication / MLKEM-AKE | Mutual Authentication / DAKE | Mutual Authentication / pMAKE-ML |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **Assumption** | - | MLWE | Hint-MLWE | MLWE | MLWE | Hint-MLWE | MLWE |
| **Comm. (B)** | **C128** | 3,168 | 2,580 | 1,600 | 4,768 | 4,180 | 3,200 |
| **Comm. (B)** | **C256** | 6,304 | 5,270 | 3,168 | 9,472 | 8,438 | 6,336 |

<sup>1</sup> **Protocol components.** The baseline BWKEM-UAKE (MLKEM-UAKE) and BWKEM-AKE (MLKEM-AKE) follow the standard KEM-based AKE paradigm: the unilateral variant transmits two KEM public keys, two KEM ciphertexts, and one MAC tag, while the mutual variant transmits three KEM public keys, three KEM ciphertexts, and two MAC tags. DUAKE transmits two Maul public keys, one Maul ciphertext, and one MAC tag; DAKE additionally transmits one ML-KEM public key, one ML-KEM ciphertext, and one MAC tag. All protocols use three rounds for unilateral authentication and four rounds for mutual authentication.

<sup>2</sup> **Parameter choices.** In Panel A, BWKEM-UAKE, BWKEM-AKE, pUAKE-BW, and pMAKE-BW use the base BW-KEM parameter sets from Table 1, while pUAKE-BW(s) and pMAKE-BW(s) use the strengthened BW-KEM parameter sets from the same table. The pUAKE-ML and pMAKE-ML rows use the adjusted AFS-KEM-ML parameters from Table 3. In Panel B, all ML-KEM-derived columns use the original standard ML-KEM parameter sets: MLKEM-UAKE, MLKEM-AKE, pUAKE-ML, and pMAKE-ML use ML-KEM-512 at C128 and ML-KEM-1024 at C256, rather than the adjusted AFS-KEM-ML parameters used in Panel A. The only non-ML-KEM entries in Panel B are the Maul-based DUAKE/DAKE baselines: their parameters are taken from Table 5 of [BCL<sup>+</sup>26], namely Maul-512 at C128 and Maul-1024 at C256; hence Panel B reports only the C128 and C256 comparison points. Notably, the Maul construction is based on ML-KEM.

<sup>3</sup> **Accounting convention.** Each MAC tag and each seed encryption \(\mathsf{c}_{\mathsf{seed}}\) is counted as \(\lambda/8\) bytes, and identity-string lengths are omitted. In Panel A, \(\lambda = 128\) for C128, \(\lambda = 256\) for C256, and \(\lambda = 512\) for C384 and C512 when using BW-KEM; for AFS-KEM-ML, \(\lambda = 256\) for C128 and C256, and \(\lambda = 512\) for C384 and C512. In Panel B, \(\lambda = 256\) at all reported levels.

<!-- PDF page 20 -->

BW-KEM public-keys, two standard BW-KEM ciphertexts, two identity strings, and two \(\lambda\)-bit XOR-protected seed values. Concretely, its messages are \(\mathsf{cpk}_A\), \((\mathsf{cpk}_B, \mathsf{ct}_A)\), \((\mathsf{id}_A, \mathsf{ct}_B, \mathsf{c}^A_{\mathsf{seed}})\), and \((\mathsf{id}_B, \mathsf{c}^B_{\mathsf{seed}})\). Similarly, the unilaterally authenticated variant pUAKE-BW transmits only one BW-KEM public-key, one standard BW-KEM ciphertext, one identity string, and one \(\lambda\)-bit XOR-protected seed value. That is, its messages are \(\mathsf{cpk}_A\), \(\mathsf{ct}_A\), and \((\mathsf{id}_A, \mathsf{c}^A_{\mathsf{seed}})\).

In contrast, straightforward adaptations of existing KEM-based AKE protocols [BCGP08, FSXY12, FSXY13, HKSU20, LL23, PWZ23, PZ23] to the same post-id setting with PFS naturally require an additional post-quantum KEM public key and an additional post-quantum KEM ciphertext to provide the corresponding unilateral or mutual authentication guarantees. Our protocols avoid this extra KEM contribution by combining the static and ephemeral components inside the AFS-KEM public-key interface.

This compact structure is particularly valuable in the post-quantum setting, where public keys and ciphertexts are typically much larger than their classical counterparts and bandwidth often dominates real-world efficiency.

*Concrete communication costs.* Table 4 reports the communication costs of our protocols and several KEM-based AKE baselines at comparable security levels. The table omits identity-string lengths for simplicity. Each MAC tag and each seed encryption \(\mathsf{c}_{\mathsf{seed}}\) is counted as \(\lambda/8\) bytes, where \(\lambda\) denotes the security parameter of the corresponding KEM level.

Panel A compares the BW-KEM-based instantiations with the adjusted AFS-KEM-ML instantiations. It includes the direct BW-KEM-based baselines BWKEM-UAKE and BWKEM-AKE, where these two protocols denote straightforward unilateral and mutual KEM-based AKE constructions instantiated with BW-KEM, following the standard parallel two-KEM and three-KEM frameworks in the post-id setting, respectively. It also includes the primary BW-KEM-based protocols pUAKE-BW and pMAKE-BW, their strengthened-parameter variants pUAKE-BW(s) and pMAKE-BW(s), and the adjusted AFS-KEM-ML alternatives pUAKE-ML and pMAKE-ML. The data show that the primary BW-KEM-based instantiations are the most compact among our reported AFS-KEX instantiations. For unilateral authentication, pUAKE-BW is smaller than pUAKE-ML by about 33.8% at C128, 8.3%–8.7% at C256–C384, and 13.1% at C512. The same relative comparison applies to the mutual-authentication protocols, since the mutual variant uses two such KEM contributions.

Panel A also illustrates the bandwidth saving obtained by the AFS-KEX structure itself. Under the base BW-KEM parameter sets, pUAKE-BW reduces communication by about 49.7% compared with BWKEM-UAKE at every listed security level, giving essentially a factor-two saving in the unilateral setting. Similarly, pMAKE-BW reduces communication by 33.0%–33.1% compared with BWKEM-AKE, matching the intuition that the mutual-authentication construction removes roughly one out of three dominant KEM public-key/ciphertext contributions. The strengthened BW-KEM variants remain substantially smaller than the direct BW-KEM-based baselines, while incurring only a modest overhead over the primary BW-KEM-based instantiations.

Panel B gives a separate comparison at the original standard ML-KEM parameter sets. In this panel, all ML-KEM-derived columns use the same unmodified standard parameters, namely ML-KEM-512 at C128 and ML-KEM-1024 at C256. Here UAKE denotes unilateral authenticated key exchange, while DUAKE denotes the Maul-based unilateral AKE baseline from [BCL<sup>+</sup>26]; its mutual-authentication counterpart is denoted by DAKE. This panel therefore isolates the structural bandwidth advantage of the AFS-KEM framework: among the ML-KEM-derived columns, the differences in communication cost come from the protocol design rather than from parameter tuning. The same saving pattern persists in Panel B. For unilateral authentication, pUAKE-ML saves 49.5%–49.7% over MLKEM-UAKE and 38.0%–39.9% over DUAKE. For mutual authentication, pMAKE-ML saves 32.9%–33.1% over MLKEM-AKE and 23.4%–24.9% over DAKE.

These reductions confirm that our AFS-KEX protocols significantly reduce communication bandwidth.

**Round-Efficient in the Post-ID Setting** The submitted protocols achieve the natural round complexity for KEM-based authenticated key exchange in the general and popular deployment setting with perfect forward secrecy. A direct adaptation of existing KEM-based authenticated key-exchange protocols [BCGP08, FSXY12, FSXY13, HKSU20, LL23, PWZ23, PZ23, BCL<sup>+</sup>26] to support the post-id setting and PFS naturally leads to four rounds for mutual authentication. Intuitively, the first

<!-- PDF page 21 -->

round conveys the initiator’s static KEM public-key material \(\mathsf{pk}_A\); the second round conveys the responder’s static KEM public-key material \(\mathsf{pk}_B\), a KEM ciphertext \(\mathsf{ct}_A\) corresponding to \(\mathsf{pk}_A\), and the responder’s ephemeral KEM public-key material \(\mathsf{pk}_e\); the third round conveys KEM ciphertexts \(\mathsf{ct}_B\) and \(\mathsf{ct}_e\) corresponding to the responder’s static and ephemeral KEM public keys, respectively, together with a MAC tag; and the fourth round conveys a final MAC tag. Accordingly, pMAKE-BW completes in four rounds, while pUAKE-BW completes in three rounds for unilateral authentication. Thus, AFS-KEX does not increase the round complexity compared with straightforward adaptations of existing KEM-based AKE designs to the same post-id setting.

**Compatibility with Standard Post-Quantum KEMs** The pMAKE and pUAKE constructions are compatible with post-quantum KEMs whose key spaces support a mild key-composition operation. Informally, the public-key and secret-key spaces should allow two valid key pairs to be efficiently combined into another valid KEM key pair. This includes MLWE-based KEMs such as BW-KEM and ML-KEM, LWE-based KEMs such as FrodoKEM [LBES25], and code-based KEMs such as HQC. For each such underlying KEM, the corresponding AFS-KEM construction can reuse the native encapsulation and decapsulation algorithms.

In particular, the submitted protocols pMAKE-BW and pUAKE-BW are instantiated directly from BW-KEM without modifying its encapsulation and decapsulation algorithms. The only additional operation is the formation of a session-specific combined public key. For a party \(U\) with long-term public key \(\mathsf{pk}_U = (\mathbf{t}_U, \rho_U)\) and ephemeral public key \(\mathsf{pk}_e^U = (\mathbf{t}_e^U, \rho_U)\), the protocol forms \(\mathsf{cpk}_U = (\mathbf{t}_c^U, \rho_U)\) with \(\mathbf{t}_c^U = \mathbf{t}_U + \mathbf{t}_e^U\). This value has the same public-key format as a standard BW-KEM public key and can therefore be used as the input to the standard encapsulation algorithm.

This interface-level compatibility is particularly valuable for deployment. By retaining the native KEM interface, the authenticated key-exchange layer can reuse existing post-quantum KEM implementations, including most of the software code and hardware circuitry of BW-KEM. This design also preserves consistency between the KEM layer and the key-exchange layer, thereby simplifying integration into authenticated key-exchange protocols and enabling incremental, low-friction deployment.

**Computational Symmetry** The protocol pMAKE-BW is computationally symmetric between the two communicating parties. Both the initiator and the responder perform the same dominant KEM operations: each generates one ephemeral key pair, forms one combined public key and secret key, performs one encapsulation and one decapsulation, derives the session and seed-protection keys, and verifies the peer’s certified identity. Thus, the two roles differ only in message order and target public key, not in the type or number of dominant cryptographic operations. More concretely, the responder encapsulates to \(\mathsf{cpk}_A\) and the initiator encapsulates to \(\mathsf{cpk}_B\); the initiator decapsulates \(\mathsf{ct}_A\) using \(\mathsf{csk}_A\) while the responder decapsulates \(\mathsf{ct}_B\) using \(\mathsf{csk}_B\); Each party also sends one XOR-protected seed value and verifies the validity of the recovered seed.

This symmetry is desirable for practical AKE deployment [BMS19], especially when both protocol roles may run on constrained platforms such as smart cards or sensor nodes. It can simplify implementation, facilitate dataflow optimization, and reduce code size, circuit area, and reconfiguration overhead. Conceptually, it also matches the goal of mutual authentication, since both parties contribute comparable static and ephemeral KEM material to the final session key. This contrasts with many lattice-based KEM-exchange designs in which one role supplies the ephemeral public key while the other role supplies the dominant KEM ciphertext computation.

**Support for Post-Specified Identities** Both submitted protocols support the post-specified-identity setting, where the peer identity and the corresponding long-term public key need not be fixed at session initiation. Instead, they are learned and authenticated during protocol execution, and are then bound to the resulting session transcript. This is the setting emphasized in the overview of Section 1: the protocol may begin before the peer’s certified public key is known, but the accepting party must still obtain an authenticated binding between the peer identity, the recovered long-term public key, and the established session key.

This setting captures IKE-style deployments, where an initiator may start a session using only the responder’s IP address, while the peer’s authenticated identity and corresponding long-term public

<!-- PDF page 22 -->

key are established only later through the identity and certificate exchange in the handshake [CH98, CK01, CK02, KHN<sup>+</sup>14]. It also captures TLS-style deployments, where a client may initially know only a service name, URL, or IP address, and obtains and validates the server’s authenticated identity and long-term public key from the certificate chain during the handshake [Res18]. In particular, a TLS client does not generally interact with a fixed server public key known before session activation, the server’s certificate and public key are rather delivered as part of the handshake.

**Stronger Resilience to Secret-State Exposure** The protocol pMAKE-BW provides stronger resilience to secret-state exposure than existing mutually authenticated KEM-based protocols, because both parties contribute both long-term and fresh ephemeral KEM key material. In pMAKE-BW, the session key is derived from KEM-derived secret values associated with four KEM public-key components: the static and ephemeral public-key components of the initiator and the static and ephemeral public-key components of the responder. The initiator-side KEM secret is \(\mathsf{K}_A\) or \(\mathsf{K}'_A\), and the responder-side KEM secret is \(\mathsf{K}_B\) or \(\mathsf{K}'_B\). Hence, both parties contribute fresh ephemeral KEM material, as well as certified static material, to the final key derivation.

This four-way contributory structure gives pMAKE-BW stronger robustness than existing mutually authenticated KEM-based protocols [BCL<sup>+</sup>26,HKNW25a]. Those protocols typically involve only three such KEM public-key components, because only one party contributes ephemeral KEM public-key material. Therefore, against a passive adversary with secret-state exposure, the session-key secrecy of pMAKE-BW is preserved as long as at least one of the four components remains uncompromised; whereas in the prior designs [BCL<sup>+</sup>26, HKNW25a], compromising the three corresponding secret sources already suffices to recover the session key. This statement should be read in the sense of the formal freshness predicate: exposures that reveal the tested session key itself, or reveal all secret material allowed by the model to determine it, are excluded from the freshness condition.

Additionally, the protocol design avoids reliance on offline precomputed encapsulation keys under static long-term public keys. Since the peer encapsulates to a fresh \(\mathsf{cpk}_U\) rather than to the long-term \(\mathsf{pk}_U\), useful encapsulation values cannot be fully precomputed before the session-specific combined public key is known. This reduces the risk associated with leakage of stored precomputed temporary values. More detailed discussions are given in Remark 9.1 (page 60).

**Stronger Resilience to Decryption-Failure Attacks** Both submitted protocols achieve stronger resilience to decryption-failure attacks (DFAs) by refreshing the effective KEM decapsulation key on a per-session basis. For a party \(U\), the long-term KEM secret key is combined with a fresh ephemeral secret key to form a combined secret key \(\mathsf{csk}_U = \mathsf{sk}_U + \mathsf{sk}_e^U\), and the corresponding encapsulation target \(\mathsf{cpk}_U\) is the sum of the long-term and ephemeral public-key components. Thus, each encapsulation is performed to a session-specific combined public key rather than directly to a fixed long-term public key.

This per-session re-randomization substantially limits key-recovery attacks against ML-KEM that rely on repeatedly targeting the same long-term KEM public key and accumulating information from decryption failures (e.g., [DGJ<sup>+</sup>19, DRV20, BS20, DB22, AWK<sup>+</sup>25]). Such attacks exploit the fact that, in standard KEM deployments, the decapsulation key remains fixed across sessions, so the adversary can aggregate failure-induced leakage over many ciphertext submissions. In AFS-KEM-based protocols, each session combines the long-term secret key with fresh, independently sampled ephemeral material. Moreover, the AKE flow gives the adversary only a session-level decapsulation attempt rather than a long-lived decryption-failure oracle under the same effective key. Consequently, an adversary targeting a given combined public key can trigger and observe at most one relevant decryption failure under that key in a completed protocol attempt. Even if the adversary actively chooses or manipulates combined public keys across sessions, the resulting ciphertexts target different combined keys, preventing the cumulative leakage required by known failure-amplification attacks.

The submitted construction does not claim to remove the need for a secure and failure-resistant KEM implementation, nor does it claim to eliminate all DFA risks at the implementation level. Rather, it reduces the protocol-level exposure of the long-term KEM public key to repeated decryption-failure amplification. A more detailed analysis of practical error rates and of the concrete security margin against DFAs is given in Subsection 3.2.

<!-- PDF page 23 -->

**Signature-Free Design** Authentication in both submitted protocols is achieved without relying on post-quantum digital signatures. Instead of signing the transcript or individual protocol messages, the protocols explicitly authenticate identities through KEM-based mechanisms together with certification-authority verification.

This signature-free design has several advantages. First, it avoids the communication and verification overhead of post-quantum signatures, such as ML-DSA, whose signatures would add non-negligible bandwidth and computation costs compared with a KEM-only design based on ML-KEM. Second, it simplifies protocol composition by relying only on KEM-based mechanisms rather than combining an AKE protocol with an additional signature layer. This can simplify both the software code and the hardware circuits used to realize the AKE protocols. Third, it naturally fits the post-specified-identity setting, because the identity can be revealed only after KEM-derived seed-protection keys have been established and is then bound to the session through the public-key recovery step.

The design still relies on a certification authority to bind identities to long-term public keys. The signature-free claim refers to the online authenticated key-exchange protocol itself: no post-quantum signature generation or verification is required for protocol messages during the protocol execution, even though the surrounding certification infrastructure may use its own authentication mechanisms.

**Perfect Forward Secrecy** Both pMAKE-BW and pUAKE-BW achieve perfect forward secrecy (PFS) by deriving session keys from fresh KEM key material associated with session-specific combined public keys. Consequently, later compromise of a long-term secret key alone does not directly reveal the session key of a completed fresh session. The essential point is that the decapsulation key used in a completed session includes an ephemeral component that is freshly generated for that session and erased after use, while the encrypted seed message acts like a MAC to support perfect forward secrecy and explicit authentication.

In pMAKE-BW, the session key is derived from two independent KEM shared secrets: \((\mathsf{K}_{\mathsf{SESSION}}, \mathsf{K}_{\mathsf{ENC}}^{A}, \mathsf{K}_{\mathsf{ENC}}^{B}) \leftarrow \mathsf{PRF}(\mathsf{K}'_A, \mathsf{K}_B)\) on the initiator side, and \((\mathsf{K}_{\mathsf{SESSION}}, \mathsf{K}_{\mathsf{ENC}}^{A}, \mathsf{K}_{\mathsf{ENC}}^{B}) \leftarrow \mathsf{PRF}(\mathsf{K}_A, \mathsf{K}'_B)\) on the responder side. Correctness guarantees \(\mathsf{K}_A = \mathsf{K}'_A\) and \(\mathsf{K}_B = \mathsf{K}'_B\) in matching honest sessions. Since the relevant decapsulation keys are combined secret keys containing ephemeral secret material (\(\mathsf{csk}_A = \mathbf{s}_A + \mathbf{s}_e^A\) and \(\mathsf{csk}_B = \mathbf{s}_B + \mathbf{s}_e^B\)), compromise of only the long-term static keys after session completion is insufficient to recompute the past KEM secrets.

In pUAKE-BW, the session key is derived from a single fresh KEM shared secret: \((\mathsf{K}_{\mathsf{SESSION}}, \mathsf{K}_{\mathsf{ENC}}^{A}) \leftarrow \mathsf{PRG}(\mathsf{K}'_A)\) on the initiator side, and \((\mathsf{K}_{\mathsf{SESSION}}, \mathsf{K}_{\mathsf{ENC}}^{A}) \leftarrow \mathsf{PRG}(\mathsf{K}_A)\) on the responder side. Correctness gives \(\mathsf{K}_A = \mathsf{K}'_A\) in matching honest sessions. As in pMAKE-BW, the exact PFS guarantee is subject to the formal freshness restrictions of the security model, especially restrictions on revealing the session key or the relevant ephemeral state. Within those restrictions, later exposure of long-term keys does not enable the adversary to reconstruct the past combined decapsulation key or distinguish the established session key from random.

**Provable Security in the ROM and QROM under the MLWE Assumption** The key-secrecy security of both pMAKE-BW and pUAKE-BW is established in the random-oracle model (ROM) and the quantum random-oracle model (QROM). Key secrecy requires that the session key of a fresh session be indistinguishable from random. The proof follows the modular route summarized earlier in this section. First, the AFS-PKE-BW instantiation is analyzed under the standard MLWE assumption. Second, the \(\mathsf{FO}_{\mathsf{AFS}}\) transform lifts the required CPA-level properties to the corresponding CCA-level AFS-KEM properties in the ROM and QROM. Third, the generic pMAKE and pUAKE AKE analyses use those AFS-KEM properties, together with the pseudorandomness of PRF or PRG, the deterministic correctness of BW-KEM.EKeyGen, and the certification-authority binding between identities and long-term public keys.

We also show that both protocols satisfy explicit authentication and match soundness. Explicit authentication requires that, except with negligible probability, an honest party accepting a session with a claimed peer identity has a corresponding peer execution. Match soundness rules out inconsistent transcript matching and ensures that matching sessions derive consistent session keys. The analyses of these properties follow the security frameworks of [SSW20, BCL<sup>+</sup>26].

<!-- PDF page 24 -->

**Compatibility with Identity-Hiding Deployment** Although identity hiding is not a property claimed by the base submitted protocols, the same AFS-KEX framework can be adapted to support it with a lightweight modification. The basic protocols described above transmit the identity string and certificate material in the clear, because the focus of the submitted specification is authenticated key exchange in the post-specified-identity setting. However, if identity privacy is desired, the credential-transmission step can be encrypted without changing the underlying AFS-KEM mechanism.

The key structural requirement is a common-reference-string (CRS) style setup in which all users share the same public matrix \(\mathbf{A}\), or equivalently the same public seed \(\mathsf{seed}_{\mathsf{pk}}\) used to derive \(\mathbf{A}\). In the BW-KEM instantiation, a long-term public key has the form \(\mathsf{pk}_A = (\mathbf{t}_A, \mathsf{seed}_{\mathsf{pk}})\) and an ephemeral public key has the form \(\mathsf{pk}_e^A = (\mathbf{t}_e^A, \mathsf{seed}_{\mathsf{pk}})\) over the same matrix. The transmitted combined public key is then \(\mathsf{cpk}_A = (\mathbf{t}_A + \mathbf{t}_e^A, \mathsf{seed}_{\mathsf{pk}})\). Since \(\mathbf{t}_e^A\) is freshly generated in each session from an independent ephemeral secret, it acts as a one-time mask of the static public-key component \(\mathbf{t}_A\). Consequently, the value \(\mathsf{cpk}_A\) is a fresh KEM-style public key and does not directly reveal which certified static public key \(\mathsf{pk}_A\) is being used.

It remains only to avoid sending the identity and certificate in the clear. This can be achieved by replacing the cleartext identity/certificate message with an AEAD ciphertext under a key derived from the KEM secret. For example, in pUAKE-BW the initiator can send an AEAD encryption of \((\mathsf{id}_A, \mathsf{seed}_A)\) under \(\mathsf{K}_{\mathsf{ENC}}^{A}\), rather than sending \((\mathsf{id}_A, \mathsf{c}_{\mathsf{seed}}^{A})\) in clear/protected separate form. The responder first decapsulates to derive \(\mathsf{K}_{\mathsf{ENC}}^{A}\), decrypts the credential ciphertext, and then performs the same reconstruction and certification check as in the base protocol. The mutually authenticated protocol can use the analogous AEAD encryption in both directions. Under this variant, the transcript contains only masked combined public keys, KEM ciphertexts, and encrypted credential material, thereby providing identity hiding against passive observers under the stated CRS assumption and AEAD confidentiality.

## 3 Analysis with respect to known attacks

### 3.1 Attacks against the underlying MLWE problem

Since the best known attacks against the MLWE problem do not exploit the underlying lattice structure, the hardness of MLWE can be analyzed in terms of the standard LWE problem. For concrete hardness estimation in most practical lattice-based cryptosystems, the primary attacks considered are two BKZ-based [CN11] strategies, namely the primal and the dual attack.

**Primal Attack** The primal attack aims to solve the unique-SVP by constructing an instance from the LWE problem. Let \(m = (l + 1)n\) denote the number of LWE samples available to the adversary. Given the matrix LWE instance \((\mathbf{A}, \mathbf{b} = \mathbf{A}\mathbf{s} + \mathbf{e}) \in \mathbb{Z}_q^{m \times ln} \times \mathbb{Z}_q^{m}\), the primal attack constructs a lattice \(\varLambda = \{\mathbf{x} \in \mathbb{Z}_q^{m+kn+1} \mid (\mathbf{A} \mid \mathbf{I}_m \mid -\mathbf{b})\mathbf{x} = 0 \mod q\}\) and then applies the BKZ lattice reduction algorithm to find the unique-SVP solution \(\mathbf{v} = (\mathbf{s}, \mathbf{e}, 1)\). We refer the reader to [ADPS16] for a detailed analysis of the primal attack.

**Dual Attack** The dual attack tries to distinguish the matrix LWE instance \((\mathbf{A}, \mathbf{b} = \mathbf{A}\mathbf{s} + \mathbf{e}) \in \mathbb{Z}_q^{m \times ln} \times \mathbb{Z}_q^{m}\) from a uniformly random sample by identifying a short vector \((\mathbf{v}, \mathbf{w})\) in the dual lattice \(\varLambda' = \{(\mathbf{x}, \mathbf{y}) \in \mathbb{Z}_q^{m} \times \mathbb{Z}_q^{ln} \mid \mathbf{A}^T\mathbf{x} = \mathbf{y} \mod q\}\). Suppose such a vector \((\mathbf{v}, \mathbf{w})\) is found. One then computes \(z = \mathbf{v}^T\mathbf{b} = \mathbf{v}^T\mathbf{A}\mathbf{s} + \mathbf{v}^T\mathbf{e} = \mathbf{w}^T\mathbf{s} + \mathbf{v}^T\mathbf{e}\), which is small and approximately Gaussian distributed if \((\mathbf{A}, \mathbf{b})\) corresponds to an LWE sample; otherwise, \(z\) is uniformly distributed modulo \(q\). We refer the reader to [Alb17, CMST25] for a detailed analysis of the dual attack.

Following the simple and conservative methodology of the core-SVP hardness [ADPS16], the best known cost of solving the \(b\)-dimensional SVP is estimated to be \(2^{0.292b}\) in the classical setting and \(2^{0.265b}\) in the quantum setting. These cost models are commonly adopted for conservative security estimates of lattice-based schemes. We estimate the classical and quantum core-SVP hardness security of BW-KEM using the Python script from [SAB<sup>+</sup>20, ADPS16, CMST25]. The concrete results are summarized in Table 3.

<!-- PDF page 25 -->

### 3.2 Attacks exploiting decryption failures

**Analysis of Error Rates in Practice.** We suggest the error rates from \(2^{-67}\) to \(2^{-74}\) are reasonable for deploying AFS-KEM-BW-based pMAKE-BW/pUAKE-BW in practice, on the following grounds.

*Practical considerations.* From a functional and implementation perspective, occasional failures at extremely low rates, such as \(2^{-67}\) per session, can be handled via standard session re-establishment or retransmission mechanisms. Moreover, as an engineering reference point, the IEEE P802.3dj project documents linked from the task-force page specify a bit-error-rate objective of at most \(10^{-13}\), i.e., approximately \(2^{-43.19}\), at the MAC/PLS service interface, after the relevant physical-layer mechanisms such as forward-error correction [IEE]. Thus, \(2^{-44}\) can be viewed as a conservative engineering reference level derived from this residual BER objective. We emphasize that this comparison is not a direct identification of the two error notions. The IEEE P802.3dj objective concerns residual transmission errors at a communication interface, whereas the failure probabilities analyzed here concern cryptographic decapsulation failures in ephemeral key-exchange sessions. Nevertheless, both quantities represent rare functional failures that can be handled by retrying the affected communication or re-establishing the affected session.

This viewpoint is also consistent with Frodo-AKE [BCD<sup>+</sup>16], where decryption failure probabilities ranging from \(2^{-41.8}\) to \(2^{-33.8}\) are considered acceptable for practical deployment. Therefore, the substantially lower failure probabilities of AFS-KEM-BW, ranging from \(2^{-67}\) to \(2^{-74}\) and lying well below the conservative reference level of \(2^{-44}\), provide a comfortable margin for practical use in ephemeral KEM-based authenticated key exchange.

*Security considerations.* Key-recovery attacks against ML-KEM exploiting decryption failures have been extensively studied [DGJ<sup>+</sup>19,DRV20,BS20,DB22,AWK<sup>+</sup>25]. In particular, finding one decryption failure with respect to a fixed long-term key significantly facilitates finding additional failures. Moreover, existing decryption-failure attacks (DFA) require the adversary to target the same secret key and collect thousands of ciphertexts that trigger decapsulation failures, thereby progressively narrowing the search space of the target key. This motivates the use of very low error rates in standard ML-KEM instantiations.

This attack pattern applies naturally to standard KEM-based AKE constructions, where an adversary can establish multiple sessions with the same user and use that user as an oracle revealing whether crafted ciphertexts induce failures. Importantly, all such failure-inducing ciphertexts correspond to the same long-term secret key, enabling the adversary to aggregate leakage across sessions.

In contrast, this attack paradigm appears substantially less applicable to our pMAKE and pUAKE. In our setting, the effective decapsulation key is a combined key \(\mathsf{csk} = \mathsf{sk}_s + \mathsf{sk}_e\), where the ephemeral component \(\mathsf{sk}_e\) is freshly sampled in each session and immediately discarded upon completion. Consequently, for any fixed combined key \(\mathsf{csk}_i\), with overwhelming probability the adversary can trigger and observe at most one decryption failure. Notably, in such a failing session, the adversary additionally obtains an OTP encryption of \(\mathsf{seed}_e\) under a uniformly random implicit-rejection key, which leaks no information about \(\mathsf{seed}_e\) by the perfect secrecy of the OTP. As a result, a single decryption failure leaks at most one inequality, yielding information that is fundamentally insufficient to recover the full high-dimensional key \(\mathsf{csk}\). Furthermore, since the fresh ephemeral component \(\mathsf{sk}_e\) continuously changes the effective target key across sessions, the adversary is structurally prevented from aggregating leakage across multiple failures, which is a prerequisite for existing decryption-failure attacks.

Even under an extremely pessimistic scenario in which a single decryption failure leaks the entire combined key \(\mathsf{csk} = \mathsf{sk}_s + \mathsf{sk}_e\) (which should not occur in practice), the security of the underlying static key remains within standard margins, as assessed in [DDGR20]. In this case, the adversary obtains noisy information on \(\mathsf{sk}_s\) with noise variance \(\sigma_e^2\). Using the leaky-LWE estimator from [DDGR20], we evaluate this setting for ML-KEM-768 and find that such leakage reduces quantum security by approximately 8.5 bits, which remains within standard post-quantum security margins. Notably, this does not contradict our proof, which does not rely on the Hint-MLWE assumption, as the combined secret key \(\mathsf{csk}\) is never revealed in the security model.

<!-- PDF page 26 -->

## 4 Efficiency and Performance Evaluation

This section describes the implementation of our submitted key-exchange scheme and reports performance benchmarks for the reference software implementation, the AVX2-optimized implementation, and the embedded ARM Cortex-M4 implementation. Although the general AFS-KEX framework supports both pMAKE-BW and pUAKE-BW, the submitted implementation realizes pMAKE-BW, the mutually authenticated four-pass protocol instantiated with BW-KEM. This is the variant submitted for evaluation, since it follows the required NGCC-compatible key-exchange interface and is the main proposed scheme. For notational simplicity, throughout this section we use AFS-KEX to denote this concrete implemented scheme, namely pMAKE-BW instantiated with BW-KEM.

**NGCC interface and simplified CA verification.** The implementation for AFS-KEX are designed for the NGCC key-exchange interface. Under this interface, each party is assumed to have obtained both the peer’s static public key and the peer’s combined public key \(\mathsf{cpk}\) before the handshake. Consequently, the certification-authority verification \(\mathsf{CA}_{\mathsf{Verf}}(\mathsf{id}, \mathsf{pk})\) reduces to checking the binding between the claimed identity and the static public key alone. This simplification is consistent with standard NGCC deployment assumptions and the NGCC key-exchange interface.

### 4.1 Reference and AVX2-optimized Benchmarking

**Implementation Overview** We first describe the x86 software implementation of the submitted AFS-KEX scheme and report its benchmark results. All measurements follow the NGCC x86 implementation self-evaluation methodology: every parameter set, every implementation version, and the full key-exchange interface are covered.

For each parameter set, the submission provides one platform-independent *reference* implementation written in portable ISO C99, and one *optimized* implementation targeting mainstream 64-bit x86 processors with the AVX2 instruction-set extension; following the NGCC self-evaluation guideline, the optimized implementation is further split into a *performance-optimized* variant and a *resource-optimized* variant. All three versions expose the same NGCC key-exchange programming interface (`kex_init`, `kex_generate_pass`\(i\)`_msg`, `kex_derive_ss`) and produce byte-identical known-answer test (KAT) vectors, so the optimized variants are drop-in replacements for the reference code. In the implementation, AFS-KEX provides three parameter sets, AFS-KEX-C128, AFS-KEX-C256, and AFS-KEX-C512, targeting the 128-, 256-, and 512-bit classical security levels, respectively. Each is instantiated directly on top of the corresponding BW-KEM parameter set: the encapsulation and decapsulation routines of BW-KEM are reused without modification, and the protocol layer adds only the composite-public-key construction, which combines a long-term and an ephemeral BW-KEM public key, together with the message-orchestration logic of the post-specified-identity handshake.

Because AFS-KEX reuses BW-KEM as its core primitive, it inherits the same implementation stack: all hashing and extendable-output functionality is instantiated with the SM3-based auxiliary functions supplied by NGCC rather than SHA-3/SHAKE; the reference implementation uses a single-lane scalar SM3 core, whereas the performance-optimized implementation provides an 8-way parallel SM3 engine over 256-bit AVX2 registers together with vectorized PRF/XOF wrappers, and the dominant arithmetic kernels (NTT, inverse NTT, base multiplication), the Barnes-Wall message codec, the centered-binomial noise sampling, and the matrix generation are all vectorized in AVX2 exactly as in the underlying BW-KEM. The protocol-orchestration logic and the composite-public-key construction are implemented in portable C and kept identical across all versions, since they are not on the arithmetic-critical path; the construction recombines long-term and ephemeral public-key material by polynomial addition and reconstructs the peer’s ephemeral public key from the seed recovered from the corresponding seed ciphertext using the underlying key-generation routine.

All experiments were conducted on a single core of an Intel® Xeon® Platinum 8575C processor with 16 GB of main memory, running Ubuntu 22.04.5 LTS (Linux kernel 5.15), with all code compiled by GCC 12.3.0. To ensure comparability, the compilation options follow the NGCC x86 self-evaluation guideline: the reference version uses `-std=c99 -Wpedantic -Wall -Wextra -O2`; the performance-optimized version uses `-O3 -march=x86-64 -mavx2 -mtune=native -flto -fomit-frame-pointer`; and the resource-optimized version uses `-Os -march=x86-64 -mavx2 -flto -fomit-frame-pointer`. Cycle counts for the x86 benchmarks are reported as medians over at least

<!-- PDF page 27 -->

**Table 5.** Performance of AFS-KEX for one complete key exchange (init + four rounds + derivation, excluding network time): median cycles and throughput in key exchanges per second. “ref” is the reference implementation, “perf” the performance-optimized AVX2 version, and “res” the resource-optimized AVX2 version.

| Instance | Cycles (median) / ref | Cycles (median) / perf | Cycles (median) / res | Throughput (exch./s) / ref | Throughput (exch./s) / perf | Throughput (exch./s) / res |
| --- | --- | --- | --- | --- | --- | --- |
| AFS-KEX-C128 | 1,627,508 | 389,046 | 749,298 | 1,716 | 7,187 | 3,636 |
| AFS-KEX-C256 | 3,807,574 | 743,118 | 1,894,836 | 718 | 3,764 | 1,452 |
| AFS-KEX-C512 | 12,729,024 | 2,007,954 | 6,835,822 | 218 | 1,390 | 402 |

**Table 6.** Transfer and storage sizes of AFS-KEX (bytes). Identical across the reference and optimized implementations.

| Instance | Pub. key | Sec. key | Pass-1 | Pass-2 | Pass-3 | Total msg. | Shared key | Passes |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| AFS-KEX-C128 | 1,568 | 3,170 | 768 | 784 | 16 | 1,568 | 16 | 4 |
| AFS-KEX-C256 | 3,136 | 6,338 | 1,440 | 1,472 | 32 | 2,944 | 32 | 4 |
| AFS-KEX-C512 | 6,272 | 12,674 | 2,944 | 3,008 | 64 | 6,016 | 64 | 4 |

1,000 executions. Static code/data/bss sizes are obtained from the `size` utility, and peak RSS is measured using `getrusage`. Following the guideline, the key-exchange performance measures one complete protocol run (initialization, the four message-generation passes, and shared-key derivation), excluding network-transmission time. Functional correctness was verified for every instance and every version by confirming that the initiator and responder derive identical shared secrets; all cases passed.

**Performance and Benchmark Results** Table 5 reports the median cycle count and the corresponding throughput (key exchanges per second) of one complete mutually-authenticated key exchange, across all three parameter sets and all three implementation versions. The performance-optimized AVX2 implementation accelerates a complete key exchange by roughly 4.2–6.3× over the reference implementation, with the largest gains at the higher security levels where the vectorized NTT and base multiplication of the underlying BW-KEM dominate; the resource-optimized variant trades part of this speedup for a smaller code footprint.

The long-term key sizes, per-pass message sizes, total transmitted data, shared-secret size, and number of protocol passes are determined by the protocol specification and are therefore identical across all three implementation versions; they are listed in Table 6. The communication profile reflects the compact, signature-free design of AFS-KEX: the protocol completes in four passes, where the first pass carries a single BW-KEM ciphertext, the second carries one BW-KEM ciphertext plus a \(\lambda\)-bit seed ciphertext, the third carries only a \(\lambda\)-bit seed ciphertext, and the fourth carries no payload (it performs final key confirmation). Crucially, the online handshake messages do not transmit any full BW-KEM public key. Instead, the peer’s ephemeral public-key material is reconstructed locally from the seed recovered from the corresponding \(\lambda\)-bit seed ciphertext. The total online communication therefore consists of two standard BW-KEM ciphertexts and two \(\lambda\)-bit seed ciphertexts, excluding long-term public-key distribution, identity strings, and certificate material. Table 7 reports the static memory footprint (text + data + bss of the self-evaluation binary, as reported by the `size` utility) and the peak resident-set size observed during execution (via `getrusage`); as with the underlying BW-KEM, the performance-optimized version has the largest static footprint because of the AVX2 assembly kernels and the 8-way SM3 engine, whereas the resource-optimized version is the most compact while retaining much of the AVX2 speedup.

Overall, the benchmarks confirm the design goals of AFS-KEX: because the protocol reuses BW-KEM without modifying its encapsulation and decapsulation routines, it directly inherits the AVX2 speedups of the underlying KEM (up to a 6.3× acceleration of a complete key exchange) while the composite-public-key construction adds only negligible overhead; the post-specified-identity handshake transmits only two standard BW-KEM ciphertexts and two \(\lambda\)-bit seed ciphertexts, avoiding the transmission of any full KEM public key in the online handshake; and the availability of both a performance-optimized

<!-- PDF page 28 -->

**Table 7.** Resource consumption of AFS-KEX (bytes): static memory (text + data + bss) and peak resident-set size (RSS).

| Instance | Static memory / ref | Static memory / perf | Static memory / res | Peak RSS / ref | Peak RSS / perf | Peak RSS / res |
| --- | --- | --- | --- | --- | --- | --- |
| AFS-KEX-C128 | 44,235 | 76,100 | 39,520 | 2,920,448 | 2,940,928 | 2,830,336 |
| AFS-KEX-C256 | 52,294 | 80,671 | 43,925 | 2,883,584 | 2,875,392 | 2,932,736 |
| AFS-KEX-C512 | 53,414 | 101,272 | 72,247 | 2,875,392 | 2,830,336 | 2,883,584 |

and a resource-optimized AVX2 build allows the same protocol to serve both high-throughput and resource-constrained software platforms without modifying the protocol interface or the test vectors.

### 4.2 ARM Cortex-M4 Benchmarking

We also develop an optimized ARM Cortex-M4 implementation of AFS-KEX and benchmark it on the STM32F4DISCOVERY board, which is equipped with an ARM Cortex-M4F core running at 24 MHz. The firmware is cross-compiled with `arm-none-eabi-gcc` from the GNU ARM Embedded Toolchain and the corresponding `binutils`. The evaluation includes three variants. The `ref` variant is the reference implementation and serves as the baseline for correctness and comparison. The `m4fspeed` variant is optimized for speed on ARM Cortex-M4, while the `m4fstack` variant is optimized for stack usage. For each parameter set, namely AFS-KEX-C128, AFS-KEX-C256, and AFS-KEX-C512, we run the tests on the `stm32f4discovery` platform with 1,000 repetitions for each measurement point. The speed benchmark measures the complete four-pass AFS-KEX flow, including `kex_init_a`, `kex_init_b`, `kex_generate_pass1`–`kex_generate_pass4`, and `kex_derive_ss_a`/`kex_derive_ss_b`. All ARM cycle counts and stack values reported below are means over these 1,000 measurements.

The speed results are shown in Table 8. Compared with the portable reference implementation, the ARM Cortex-M4 speed-optimized implementation reduces the total measured cycle count by 2.14×, 2.34×, and 3.72× for AFS-KEX-C128, AFS-KEX-C256, and AFS-KEX-C512, respectively, where the total is computed as the sum of the two initialization routines, the four pass-generation routines, and the two shared-secret derivation routines. The stack-usage results are shown in Table 9. The ARM Cortex-M4 stack-optimized implementation reduces the maximum observed stack usage by 42.1%, 54.4%, and 55.0% for AFS-KEX-C128, AFS-KEX-C256, and AFS-KEX-C512, respectively, compared with the corresponding reference implementation.

**Table 8.** Speed of AFS-KEX on ARM Cortex-M4 (Unit: clock cycle).

| Parameter Set | Scheme | Init A | Init B | Pass 1 | Pass 2 | Pass 3 | Pass 4 | SS A | SS B |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| AFS-KEX-C128 | ref | 2,138,494 | 2,138,284 | 1,312,393 | 2,901,694 | 2,689,193 | 1,127,869 | 156 | 157 |
| AFS-KEX-C128 | m4fspeed | 1,072,017 | 1,071,926 | 595,857 | 1,264,028 | 1,189,554 | 545,446 | 156 | 157 |
| AFS-KEX-C256 | ref | 5,129,646 | 5,127,709 | 2,781,005 | 6,197,761 | 5,882,675 | 2,533,987 | 170 | 171 |
| AFS-KEX-C256 | m4fspeed | 2,313,327 | 2,312,351 | 1,150,678 | 2,459,810 | 2,424,305 | 1,133,854 | 170 | 171 |
| AFS-KEX-C512 | ref | 16,179,000 | 16,181,273 | 8,587,673 | 18,872,172 | 18,121,591 | 8,032,045 | 192 | 193 |
| AFS-KEX-C512 | m4fspeed | 4,516,378 | 4,516,942 | 2,252,159 | 4,847,487 | 4,765,516 | 2,207,576 | 192 | 193 |

**Table 9.** Stack usage of AFS-KEX on ARM Cortex-M4 (Unit: byte).

| Parameter Set | Scheme | Init A | Init B | Pass 1 | Pass 2 | Pass 3 | Pass 4 | SS A | SS B |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| AFS-KEX-C128 | ref | 20,285 | 20,285 | 10,395 | 11,259 | 16,659 | 13,156 | 9 | 9 |
| AFS-KEX-C128 | m4fstack | 11,738 | 11,738 | 4,912 | 5,011 | 8,361 | 7,689 | 10 | 9 |
| AFS-KEX-C256 | ref | 42,056 | 42,053 | 20,201 | 21,802 | 32,593 | 27,858 | 10 | 9 |
| AFS-KEX-C256 | m4fstack | 19,159 | 19,159 | 6,061 | 6,233 | 11,901 | 11,109 | 10 | 9 |
| AFS-KEX-C512 | ref | 82,442 | 82,444 | 38,807 | 42,040 | 63,669 | 54,150 | 9 | 9 |
| AFS-KEX-C512 | m4fstack | 37,063 | 37,063 | 10,920 | 11,213 | 22,600 | 21,055 | 10 | 10 |

<!-- PDF page 29 -->

## 5 Preliminaries

**Notation.** The security parameter is denoted by \(\lambda\). The set \(\{0, \ldots, q-1\}\) is denoted by \([q]\). PPT refers to probabilistic polynomial-time algorithms, and QPT refers to quantum polynomial-time algorithms. We use standard asymptotic notation, such as \(O(\cdot)\) and \(\mathsf{negl}(\cdot)\). All sequences are indexed from 0. For a sequence \(X\), we write \(X[i]\) to denote its \(i + 1\)-th element. For a finite set \(\mathcal{X}\), the notation \(x \xleftarrow{\$} \mathcal{X}\) denotes uniform sampling from \(\mathcal{X}\), while sampling from a distribution \(\mathcal{D}\) is written as \(x \xleftarrow{\$} \mathcal{D}\). The notations \(\Pr[P : G]\) and \(\Pr[P \mid G]\) denote the probability that the predicate \(P\) holds when its variables are instantiated by the execution of program \(G\). The notation \(x \triangleq y\) denotes that \(x\) is defined to be equal to \(y\). For a randomized algorithm \(A\), we write \(y \xleftarrow{\$} A(x)\); for a deterministic algorithm \(A\), we write \(y \leftarrow A(x)\). The expression \(x \mathrel{=?} y\) evaluates to 1 if \(x = y\), and to 0 otherwise. For a Boolean predicate \(P\), we write \([P]\) for its indicator value, i.e., \([P] = 1\) if \(P\) holds and \([P] = 0\) otherwise. The size of a set \(X\) is denoted by \(\lvert X \rvert\). The notation \(A^{\mathsf{H}}\) (resp. \(A^{\lvert \mathsf{H} \rangle}\)) denotes that algorithm \(A\) is given classical (resp. quantum) access to the oracle \(\mathsf{H}\).

### 5.1 Cryptographic Primitives

**Definition 5.1 (Public-Key Encryption).** A public-key encryption (PKE) scheme over the message space \(\mathcal{M}\) consists of three algorithms \((\mathsf{Gen}, \mathsf{Enc}, \mathsf{Dec})\).

- The key-generation algorithm \(\mathsf{Gen}\) takes as input the security parameter \(\lambda\) and outputs a key pair \((\mathsf{pk}, \mathsf{sk})\), denoted \((\mathsf{pk}, \mathsf{sk}) \xleftarrow{\$} \mathsf{Gen}(1^{\lambda})\). Usually, we will omit the input of \(\mathsf{Gen}\) for brevity.
- The encryption algorithm \(\mathsf{Enc}\) takes as input a public key \(\mathsf{pk}\) and a message \(m \in \mathcal{M}\), and outputs a ciphertext \(\mathsf{ct}\), denoted \(\mathsf{ct} \xleftarrow{\$} \mathsf{Enc}(\mathsf{pk}, m)\).
- The decryption algorithm \(\mathsf{Dec}\) is deterministic and takes as input a secret key \(\mathsf{sk}\) and a ciphertext \(\mathsf{ct}\), and outputs either a message \(m' \in \mathcal{M}\) or the failure symbol \(\perp\), denoted \(m' \leftarrow \mathsf{Dec}(\mathsf{sk}, \mathsf{ct})\).

A PKE scheme is called deterministic (DPKE) if \(\mathsf{Enc}\) is deterministic.

**Correctness.** A PKE scheme is said to be \(\delta\)-correct if

\[
\mathbb{E}_{(\mathsf{pk},\mathsf{sk}) \xleftarrow{\$} \mathsf{Gen}} \left[ \max_{m \in \mathcal{M}} \Pr\left[ \mathsf{Dec}(\mathsf{sk}, \mathsf{ct}) \neq m : \mathsf{ct} \xleftarrow{\$} \mathsf{Enc}(\mathsf{pk}, m) \right] \right] \le \delta,
\]

where the expectation is over \((\mathsf{pk}, \mathsf{sk}) \xleftarrow{\$} \mathsf{Gen}\). A scheme is perfectly correct if \(\delta = 0\).

**Definition 5.2 (Key Encapsulation Mechanism).** A key encapsulation mechanism (KEM) over \(\mathcal{K}\) is a tuple of algorithms \((\mathsf{Gen}, \mathsf{Encaps}, \mathsf{Decaps})\).

- \((\mathsf{pk}, \mathsf{sk}) \xleftarrow{\$} \mathsf{Gen}(1^{\lambda})\): the key-generation algorithm takes as input the security parameter \(\lambda\) and outputs a key pair \((\mathsf{pk}, \mathsf{sk})\). We usually omit the input of \(\mathsf{Gen}\) for brevity.
- \((\mathsf{ct}, K) \xleftarrow{\$} \mathsf{Encaps}(\mathsf{pk})\): the encapsulation algorithm takes as input a public key \(\mathsf{pk}\) and outputs a pair \((\mathsf{ct}, K)\), where \(K \in \mathcal{K}\) and \(\mathsf{ct} \in \mathcal{C}\).
- \(K' \leftarrow \mathsf{Decaps}(\mathsf{sk}, \mathsf{ct})\): the decapsulation algorithm takes as input a secret key \(\mathsf{sk}\) and a ciphertext \(\mathsf{ct}\), and outputs either a key \(K' \in \mathcal{K}\) or the rejection symbol \(\perp\) (if explicit rejection is allowed).

**Correctness.** A KEM is said to be \(\delta\)-correct if

\[
\Pr\left[ \mathsf{Decaps}(\mathsf{sk}, \mathsf{ct}) \neq K \;\middle\vert\; (\mathsf{pk}, \mathsf{sk}) \xleftarrow{\$} \mathsf{Gen};\ (\mathsf{ct}, K) \xleftarrow{\$} \mathsf{Encaps}(\mathsf{pk}) \right] \le \delta.
\]

**Min-Entropy of KEM Public Keys.** We say that honestly generated KEM public keys have min-entropy at least \(k\) if for any fixed \(\hat{\mathsf{pk}} \in \mathcal{PK}\) it holds that \(\Pr_{(\mathsf{pk},\mathsf{sk}) \xleftarrow{\$} \mathsf{Gen}(1^{\lambda})}[\mathsf{pk} = \hat{\mathsf{pk}}] \le 2^{-k}\).

**Definition 5.3 (PRG).** A pseudorandom generator (PRG) is a deterministic polynomial-time algorithm \(\mathsf{PRG} : \{0,1\}^n \to \{0,1\}^{\ell(n)}\) with \(\ell(n) > n\). For an adversary \(\mathcal{A}\), its IND-PRG advantage is defined as

\[
\mathsf{Adv}_{\mathsf{PRG},\mathcal{A}}^{\mathsf{IND\text{-}PRG}} = \left\lvert \Pr[s \xleftarrow{\$} \{0,1\}^n : \mathcal{A}(\mathsf{PRG}(s)) \Rightarrow 1] - \Pr\left[ r \xleftarrow{\$} \{0,1\}^{\ell(n)} : \mathcal{A}(r) \Rightarrow 1 \right] \right\rvert.
\]

<!-- PDF page 30 -->

**Definition 5.4 (Dual-PRF).** A pseudorandom function (PRF) is a keyed function \(\mathsf{PRF} : \mathcal{K} \times \mathcal{L} \to \{0,1\}^{\lambda}\). For an adversary \(\mathcal{A}\), its PRF advantage is defined as

\[
\mathsf{Adv}_{\mathcal{A}}^{\mathsf{PRF}} = \left\lvert \Pr\left[ \mathsf{k} \xleftarrow{\$} \mathcal{K} : \mathcal{A}^{\mathsf{PRF}(\mathsf{k},\cdot)} \Rightarrow 1 \right] - \Pr\left[ \mathcal{A}^{\mathcal{R}(\cdot)} \Rightarrow 1 \right] \right\rvert,
\]

where \(\mathcal{R} : \mathcal{L} \to \{0,1\}^{\lambda}\) is a uniformly random function. A PRF satisfies dual-PRF security [Bel06] if both \(\mathsf{PRF}\) and the swapped function \(\mathsf{PRF}'(x, y) = \mathsf{PRF}(y, x)\) are secure PRFs. In our analysis, we assume dual-PRF security for \(\mathsf{PRF}\).

### 5.2 (Quantum-Accessible) Random Oracle Model

We refer the reader to [NC00] for foundational concepts in quantum computation and quantum information. The Random Oracle Model (ROM) [BR93] provides an idealized framework for cryptographic analysis in which a hash function is treated as a publicly accessible random oracle. In this model, an adversary can only obtain the value of a hash function \(\mathsf{H}(x)\) by querying the random oracle on \(x\), effectively treating \(\mathsf{H}\) as a truly random function. In the quantum setting, an adversary may evaluate this function on superpositions of inputs. Consequently, the Quantum-Accessible Random Oracle Model (QROM) extends the ROM by allowing quantum adversaries to make superposition queries to the random oracle [BDF<sup>+</sup>11]. In the following, we introduce key technical lemmas in the QROM that will be used throughout this paper.

**Lemma 5.5 (Simulating the Random Oracle [Zha12, Theorem 6.1]).** Let \(\mathsf{H}\) be an oracle drawn uniformly at random from the set of \(2q\)-wise independent functions. Then, any quantum algorithm making at most \(q\) queries to \(\mathsf{H}\) has zero advantage in distinguishing \(\mathsf{H}\) from a truly random function.

**Lemma 5.6 (Hash Function as a PRF in the QROM [BHH<sup>+</sup>19, Corollary 1]).** Let \(\mathsf{H} : \mathcal{K} \times \mathcal{X} \to \mathcal{Y}\) be a quantum-accessible random oracle. Define the keyed function family \(\mathsf{F} = \{\mathsf{F}_k\}_{k \in \mathcal{K}}\) by \(\mathsf{F}_k(x) := \mathsf{H}(k, x)\). Let \(\mathcal{A}\) be a quantum IND-PRF adversary that makes \(q\) quantum queries to \(\mathsf{H}\) and any number of queries to a challenge oracle \(\mathcal{O}_b\), where \(b \xleftarrow{\$} \{0,1\}\) and \(\mathcal{O}_0(\cdot) = \mathsf{H}(k, \cdot)\) for \(k \xleftarrow{\$} \mathcal{K}\), and \(\mathcal{O}_1 \xleftarrow{\$} \mathcal{Y}^{\mathcal{X}}\) is a uniformly random function. Then

\[
\left\lvert \Pr[b = b' : b' \leftarrow \mathcal{A}^{\mathcal{O}_b, \mathsf{H}}] - \frac{1}{2} \right\rvert \le \frac{2q}{\sqrt{\lvert \mathcal{K} \rvert}}.
\]

**Lemma 5.7 (Generic Search Problem [HRS16, Lemma 3]).** Let \(\gamma \in [0, 1]\) and let \(Z\) be a finite set. Define the function \(N_1 : Z \to \{0,1\}\) such that for each \(z \in Z\), \(N_1(z) = 1\) with probability \(p_z \le \gamma\), and \(N_1(z) = 0\) otherwise. Let \(N_2\) be the constant-zero function: \(N_2(z) = 0\) for all \(z\). If a quantum oracle algorithm \(\mathcal{A}\) makes at most \(q\) queries to \(N_1\) (or \(N_2\)), then

\[
\left\lvert \Pr[b = 1 : b \leftarrow \mathcal{A}^{N_1}] - \Pr[b = 1 : b \leftarrow \mathcal{A}^{N_2}] \right\rvert \le 8(q+1)^2 \gamma.
\]

**Lemma 5.8 (Single-Point Reprogramming in the QROM, adapted from [GHHM21, Proposition 2]).** Let \(X\) and \(Y\) be finite sets. Consider the following two experiments \(\mathsf{Repro}_0\) and \(\mathsf{Repro}_1\). First, sample a random oracle \(\mathsf{O}_0 \xleftarrow{\$} Y^X\) and set \(\mathsf{O}_1 := \mathsf{O}_0\). A quantum distinguisher \(\mathcal{D}\) is given quantum access to \(\mathsf{O}_b\), where \(b \in \{0,1\}\), and may issue one adaptive reprogramming oracle \(\mathsf{Reprogram}\). In \(\mathsf{Reprogram}\), the experiment samples \(x^* \xleftarrow{\$} X\) and \(y^* \xleftarrow{\$} Y\), sets \(\mathsf{O}_1(x^*) := y^*\), and returns \(x^*\) to \(\mathcal{D}\). If \(\mathcal{D}\) makes at most \(q\) quantum queries to the random oracle, then

\[
\left\lvert \Pr[\mathsf{Repro}_1^{\mathcal{D}} \Rightarrow 1] - \Pr[\mathsf{Repro}_0^{\mathcal{D}} \Rightarrow 1] \right\rvert \le \frac{3}{2} \sqrt{\frac{q}{\lvert X \rvert}}.
\]

Ambainis et al. [AHU19] propose a variant of OW2H called the semi-classical oracle \(\mathcal{O}_S^{SC}\), which performs a semi-classical measurement only on the output \(\lvert f_S(x) \rangle\) but not on the input \(\lvert x \rangle\). Here, \(f_S\) is the indicator function such that \(f_S(x) = 1\) if \(x \in S\), and 0 otherwise.

**Semi-classical oracle.** Roughly speaking, the semi-classical oracle \(\mathcal{O}_S^{SC}\) measures only the output \(\lvert f_S(x) \rangle\) but not the input \(\lvert x \rangle\), where \(f_S\) is the indicator function such that \(f_S(x) = 1\) if \(x \in S\) and 0 otherwise. Formally, for a query to \(\mathcal{O}_S^{SC}\) with \(\sum_{x,z} a_{x,z} \lvert x \rangle \lvert z \rangle\), \(\mathcal{O}_S^{SC}\) performs the following steps:

<!-- PDF page 31 -->

1. Initialize a single qubit \(L\) with \(\lvert 0\rangle\),
2. Transform \(\sum_{x,z} a_{x,z}\lvert x\rangle\lvert z\rangle\lvert 0\rangle\) into \(\sum_{x,z} a_{x,z}\lvert x\rangle\lvert z\rangle\lvert f_S(x)\rangle\),
3. Measure the qubit \(L\).

After performing this semi-classical measurement, the query state becomes \(\sum_{x,z:f_S(x)=y} a_{x,z}\lvert x\rangle\lvert z\rangle\) (non-normalized), where the measurement output is \(y \in \{0,1\}\).

**Lemma 5.9 (Semi-classical OW2H [AHU19, Theorem 1]).** Let \(S \subseteq X\) be random. Let \(\mathcal{O}_1\), \(\mathcal{O}_2\) be oracles with domain \(X\) and codomain \(Y\) such that \(\mathcal{O}_1(x) = \mathcal{O}_2(x)\) for any \(x \notin S\). Let \(z\) be a random bitstring. (The oracles \(\mathcal{O}_1\), \(\mathcal{O}_2\), \(S\), and \(z\) may have an arbitrary joint distribution \(D\).) Let \(\mathcal{O}_S^{SC}\) be an oracle that performs the semi-classical measurements corresponding to the projectors \(M_y\), where \(M_y := \sum_{x \in X : f_S(x)=y} \lvert x\rangle\langle x\rvert\) (\(y \in \{0,1\}\)). Let \(\mathcal{O}_2 \setminus S\) (“\(\mathcal{O}_2\) punctured on \(S\)") be an oracle that first queries \(\mathcal{O}_S^{SC}\) and then \(\mathcal{O}_2\). Let \(A^{\mathcal{O}_1}(z)\) be an oracle algorithm with query depth \(q\). Let \(\mathsf{Find}\) denote the event that during the execution of \(A^{\mathcal{O}_2 \setminus S}(z)\), \(\mathcal{O}_S^{SC}\) outputs 1 during the semi-classical measurements. Then:

\[
\begin{aligned}
P_{left} &:= \Pr[b = 1 : (\mathcal{O}_1, \mathcal{O}_2, S, z) \leftarrow D, b \leftarrow A^{\mathcal{O}_1}(z)] \\
P_{right} &:= \Pr[b = 1 : (\mathcal{O}_1, \mathcal{O}_2, S, z) \leftarrow D, b \leftarrow A^{\mathcal{O}_2}(z)] \\
P_{find} \ &:= \Pr[\mathsf{Find} : (\mathcal{O}_1, \mathcal{O}_2, S, z) \leftarrow D, A^{\mathcal{O}_2 \setminus S}(z)]
\end{aligned}
\]

Then: \(\lvert P_{left} - P_{right}\rvert \le 2\sqrt{(q+1)P_{find}}\), and \(\left\lvert \sqrt{P_{left}} - \sqrt{P_{right}} \right\rvert \le 2\sqrt{(q+1)P_{find}}\). The lemma also holds with the bound \(\sqrt{(q+1)P_{find}}\) for an alternative definition of \(P_{right} = \Pr[b = 1 \wedge \neg\mathsf{Find} : (\mathcal{O}_1, \mathcal{O}_2, S, z) \leftarrow D, b \leftarrow A^{\mathcal{O}_2 \setminus S}(z)]\).

**Lemma 5.10 (Search in semi-classical oracle [AHU19, Corollary 1]).** Suppose that \(S\) and \(z\) are independent, and that \(A\) is a \(q\)-query algorithm. Let \(P_{max} := \max_{x \in X} \Pr[x \in S]\). Then \(\Pr[\mathsf{Find} : A^{O_S^{SC}}(z)] \le 4q \cdot P_{max}\).

**Lemma 5.11 ((Single-input) Measure-and-Reprogram, adapted from [DFM20, Theorem 2]).** Let \(\mathcal{X}\) and \(\mathcal{Y}\) be finite non-empty sets. Let \(A\) be an arbitrary oracle quantum algorithm that makes at most \(q\) queries to a uniformly random \(\mathsf{H} : \mathcal{X} \to \mathcal{Y}\) and outputs some \(x \in \mathcal{X}\) together with a (possibly quantum) output \(z\). Let \(S^A(\Theta)\) be an oracle algorithm that, on input a uniformly random \(\Theta \in \mathcal{Y}\), randomly samples a pair \((i,b) \in ([q] \times \{0,1\}) \cup \{(q,0)\}\), runs \(A^{\lvert \mathsf{H}_i\rangle}\) to obtain a (possibly quantum) output \(z\). The oracle \(\mathsf{H}_i\) is specified as follows: \(S\) measures \(A\)’s \((i+1)\)-th query input to obtain \(x\), answers \(A\)’s \(\ell\)-th \(\mathsf{H}\)-query using \(\mathsf{H}\) if \(\ell < i+1+b\), and answers it using \(\mathsf{H}_{x\Theta}\) (\(\mathsf{H}_{x\Theta}(x) = \Theta\) and \(\mathsf{H}_{x\Theta}(x') = \mathsf{H}(x')\) for all \(x' \ne x\)) for \(\ell \ge i+1+b\). Finally, \(S^A(\Theta)\) outputs \((x,z)\). Then for any fixed \(x_0 \in \mathcal{X}\) and any (possibly quantum) predicate \(V\), it holds that

\[
\begin{aligned}
&\Pr_{\Theta}\left[x = x_0 \wedge V(x, \Theta, z) \ : \ (x,z) \leftarrow S^A(\Theta)\right] \\
&\ge \frac{1}{(2q+1)^2} \Pr_{\mathsf{H}}\left[x = x_0 \wedge V\big(x, \mathsf{H}(x), z\big) \ : \ (x,z) \leftarrow A^{\mathsf{H}}\right] .
\end{aligned}
\]

## 6 Authenticated Forward-Secure KEM and Its Generic Construction

This section introduces the authenticated forward-secure key encapsulation mechanism, denoted by AFS-KEM, together with its generic construction. We first define the syntax, correctness requirements, and security notions of AFS-KEM. We then introduce the corresponding authenticated forward-secure public-key encryption primitive, denoted by AFS-PKE. Finally, we show how to obtain a CCA-secure AFS-KEM from a CPA-secure AFS-PKE via a Fujisaki–Okamoto-type transform [FO99, FO13, HHK17]. Once the appropriate definition of AFS-PKE is established, the transform can be applied in a natural manner, and the resulting security proof closely follows those for standard KEM constructions [JZC<sup>+</sup>18, JZM19, BHH<sup>+</sup>19, AHU19, DHK<sup>+</sup>21].

<!-- PDF page 32 -->

### 6.1 Authenticated Forward-Secure KEM

The AFS-KEM serves as a core cryptographic component of the AKE protocols presented in Section 9. Informally, the AFS-KEM allows one to combine a static key pair (used for authentication) with an ephemeral key pair (which provides additional forward security even if the static public key is compromised) into a single combined KEM key pair. This combined KEM key pair is then used as the key material for the encapsulation and decapsulation algorithms, respectively. We now give the formal definition of AFS-KEM.

**Definition 6.1 (Authenticated Forward-Secure KEM).** An authenticated forward-secure key encapsulation mechanism (AFS-KEM) over \(\mathcal{K}\) is a tuple of algorithms \(\varPi_{\mathsf{AFS\text{-}KEM}} = (\mathsf{SKeyGen}, \mathsf{EKeyGen}, \mathsf{EKeyGen}_{\mathsf{c}}, \mathsf{CombPK}, \mathsf{CombSK}, \mathsf{ExtractPK}, \mathsf{Encaps}_{\mathsf{AFS}}, \mathsf{Decaps}_{\mathsf{AFS}})\).

- \((\mathsf{pk}_s, \mathsf{sk}_s) \leftarrow_\$ \mathsf{SKeyGen}(1^\lambda)\): the long-term key-generation algorithm outputs a static key pair \((\mathsf{pk}_s, \mathsf{sk}_s) \in \mathcal{PK}_s \times \mathcal{SK}_s\).
- \((\mathsf{pk}_e, \mathsf{sk}_e) \leftarrow \mathsf{EKeyGen}(\mathsf{pk}_s, \mathsf{seed})\): the ephemeral key-generation algorithm takes as input the static public key \(\mathsf{pk}_s\) and an explicit seed \(\mathsf{seed} \leftarrow_\$ \{0,1\}^\lambda\), and deterministically outputs an ephemeral key pair \((\mathsf{pk}_e, \mathsf{sk}_e) \in \mathcal{PK}_e \times \mathcal{SK}_e\).
- \((\mathsf{pk}_e, \mathsf{sk}_e) \leftarrow \mathsf{EKeyGen}_{\mathsf{c}}(\mathsf{cpk}, \mathsf{seed})\): the second ephemeral key-generation algorithm takes as input the composite public key \(\mathsf{cpk}\) and an explicit seed \(\mathsf{seed} \leftarrow_\$ \{0,1\}^\lambda\), and deterministically outputs an ephemeral key pair \((\mathsf{pk}_e, \mathsf{sk}_e) \in \mathcal{PK}_e \times \mathcal{SK}_e\).
- \(\mathsf{cpk} \leftarrow \mathsf{CombPK}(\mathsf{pk}_s, \mathsf{pk}_e)\): the public-key combination algorithm takes a static public key \(\mathsf{pk}_s\) and an ephemeral public key \(\mathsf{pk}_e\) as input, and outputs a composite public key \(\mathsf{cpk}\).
- \(\mathsf{csk} \leftarrow \mathsf{CombSK}(\mathsf{sk}_s, \mathsf{sk}_e)\): the secret-key combination algorithm takes a static secret key \(\mathsf{sk}_s\) and an ephemeral secret key \(\mathsf{sk}_e\) as input, and outputs a composite secret key \(\mathsf{csk}\). For notational convenience, we write \(\mathsf{CombK}(\mathsf{pk}_s, \mathsf{sk}_s, \mathsf{pk}_e, \mathsf{sk}_e) := (\mathsf{CombPK}(\mathsf{pk}_s, \mathsf{pk}_e), \mathsf{CombSK}(\mathsf{sk}_s, \mathsf{sk}_e))\).
- \(\mathsf{pk}_s \leftarrow \mathsf{ExtractPK}(\mathsf{cpk}, \mathsf{pk}_e)\): the public-key extraction algorithm takes as input the composite public key \(\mathsf{cpk}\) and the ephemeral public key \(\mathsf{pk}_e\), and deterministically outputs the static public key \(\mathsf{pk}_s\).
- \((\mathsf{ct}, K) \leftarrow_\$ \mathsf{Encaps}_{\mathsf{AFS}}(\mathsf{cpk})\): the encapsulation algorithm takes as input the composite public key and outputs a ciphertext–key pair \((\mathsf{ct}, K)\), where \(\mathsf{ct} \in \mathcal{CT}\) and \(K \in \mathcal{K}\).
- \(K' \leftarrow \mathsf{Decaps}_{\mathsf{AFS}}(\mathsf{csk}, \mathsf{ct})\): the decapsulation algorithm takes as input the composite secret key and a ciphertext, and outputs either the corresponding key \(K' \in \mathcal{K}\) or the rejection symbol \(\bot\).

**Correctness for AFS-KEM.** An AFS-KEM scheme \(\varPi_{\mathsf{AFS\text{-}KEM}}\) is \(\delta\)-correct if \(\Pr[\mathsf{Decaps}_{\mathsf{AFS}}(\mathsf{csk}, \mathsf{ct}) \ne K] \le \delta\), where \((\mathsf{pk}_s, \mathsf{sk}_s) \leftarrow_\$ \mathsf{SKeyGen}(1^\lambda)\), \(\mathsf{seed} \leftarrow_\$ \{0,1\}^\lambda\), \((\mathsf{pk}_e, \mathsf{sk}_e) \leftarrow \mathsf{EKeyGen}(\mathsf{pk}_s, \mathsf{seed})\), \(\mathsf{cpk} \leftarrow \mathsf{CombPK}(\mathsf{pk}_s, \mathsf{pk}_e)\), \(\mathsf{csk} \leftarrow \mathsf{CombSK}(\mathsf{sk}_s, \mathsf{sk}_e)\), and \((\mathsf{ct}, K) \leftarrow_\$ \mathsf{Encaps}_{\mathsf{AFS}}(\mathsf{cpk})\).

Equivalently, we can define \(\delta\)-correct as a correctness-failure experiment \(\mathsf{Exp}^{\mathsf{corr}}_{\mathsf{AFS\text{-}KEM}}(1^\lambda)\) that honestly samples all values as above and outputs 1 if and only if \(\mathsf{Decaps}_{\mathsf{AFS}}(\mathsf{csk}, \mathsf{ct}) \ne K\). Thus, \(\varPi_{\mathsf{AFS\text{-}KEM}}\) is \(\delta\)-correct if and only if \(\Pr\left[\mathsf{Exp}^{\mathsf{corr}}_{\mathsf{AFS\text{-}KEM}}(1^\lambda) = 1\right] \le \delta\).

We further require AFS-KEM to satisfy the following two perfect correctness properties.

**Perfect ExtractPK-Correctness.** An authenticated forward-secure KEM \(\varPi_{\mathsf{AFS\text{-}KEM}}\) is said to satisfy *perfect ExtractPK-correctness* if, for all \(\mathsf{pk}_s \in \mathcal{PK}_s\) and \(\mathsf{pk}_e \in \mathcal{PK}_e\), it holds that \(\mathsf{ExtractPK}\big(\mathsf{CombPK}(\mathsf{pk}_s, \mathsf{pk}_e), \mathsf{pk}_e\big) = \mathsf{pk}_s\).

**Ephemeral Key Generation Equivalence.** An authenticated forward-secure KEM \(\varPi_{\mathsf{AFS\text{-}KEM}}\) is said to satisfy *Ephemeral Key Generation Equivalence* if, for all \(\mathsf{pk}_s \in \mathcal{PK}_s\) and \((\mathsf{pk}_e, \mathsf{sk}_e) \leftarrow \mathsf{EKeyGen}(\mathsf{pk}_s, \mathsf{seed})\) from some \(\mathsf{seed}\), it holds that \(\mathsf{EKeyGen}(\mathsf{pk}_s, \mathsf{seed}) = \mathsf{EKeyGen}_{\mathsf{c}}(\mathsf{CombPK}(\mathsf{pk}_s, \mathsf{pk}_e), \mathsf{seed})\).

We next introduce the following entropy-related notions, which characterize the min-entropy of the combined public key and ciphertext, respectively.

**Min-Entropy of the Combined Public Key.** An authenticated forward-secure KEM \(\varPi_{\mathsf{AFS\text{-}KEM}}\) is said to have combined public keys with min-entropy at least \(k\) if, for every fixed long-term public key \(\mathsf{pk}_s \in \mathcal{PK}_s\) and every \(\mathsf{cpk}' \in \mathcal{CPK}\), it holds that \(\Pr_{\mathsf{seed} \leftarrow_\$ \{0,1\}^\lambda}\left[\mathsf{CombPK}(\mathsf{pk}_s, \mathsf{pk}_e) = \mathsf{cpk}'\right] \le 2^{-k}\), where \((\mathsf{pk}_e, \mathsf{sk}_e) \leftarrow \mathsf{EKeyGen}(\mathsf{pk}_s, \mathsf{seed})\), and the probability is taken over the randomness of \(\mathsf{seed}\).

<!-- PDF page 33 -->

**Game** \(\mathsf{IND\text{-}SCCA}_{\mathsf{AFS\text{-}KEM}}(\mathcal{A})\)

1: \((\mathsf{pk}_s^*, \mathsf{sk}_s^*) \leftarrow_\$ \mathsf{SKeyGen}(1^\lambda)\) \
2: \(\mathsf{seed}_e^* \leftarrow_\$ \{0,1\}^\lambda\) \
3: \((\mathsf{pk}_e^*, \mathsf{sk}_e^*) \leftarrow \mathsf{EKeyGen}(\mathsf{pk}_s^*, \mathsf{seed}_e^*)\) \
4: \(\mathsf{cpk}^* \leftarrow \mathsf{CombPK}(\mathsf{pk}_s^*, \mathsf{pk}_e^*)\) \
5: \(\mathsf{csk}^* \leftarrow \mathsf{CombSK}(\mathsf{sk}_s^*, \mathsf{sk}_e^*)\) \
6: \(\mathsf{L}_e := \{(\mathsf{cpk}^*, \mathsf{pk}_e^*, \mathsf{sk}_e^*, \mathsf{seed}_e^*)\}\) \
7: \(b \leftarrow_\$ \{0,1\}\) \
8: \((\mathsf{ct}^*, \mathsf{K}_0^*) \leftarrow_\$ \mathsf{Encaps}_{\mathsf{AFS}}(\mathsf{cpk}^*)\) \
9: \(\mathsf{K}_1^* \leftarrow_\$ \mathcal{K}\) \
10: \(b' \leftarrow \mathcal{A}^{\mathcal{O}^{\mathsf{EKeyGen}}, \mathcal{O}^{\mathsf{Dec}_s}}\) \
11: &emsp;\((\mathsf{cpk}^*, \mathsf{pk}_s^*, \mathsf{seed}_e^*, \mathsf{ct}^*, \mathsf{K}_b^*)\) \
12: **return** \(b' ? = b\)

**Game** \(\mathsf{IND\text{-}LCK\text{-}SCCA}_{\mathsf{AFS\text{-}KEM}}(\mathcal{A})\)

1: \((\mathsf{pk}_s^*, \mathsf{sk}_s^*) \leftarrow_\$ \mathsf{SKeyGen}(1^\lambda)\) \
2: \(\mathsf{L}_e := \emptyset\) \
3: \(\mathsf{cpk}^* \leftarrow \mathcal{A}^{\mathcal{O}^{\mathsf{EKeyGen}}, \mathcal{O}^{\mathsf{Dec}_s}}(\mathsf{pk}_s^*)\) \
4: \(b \leftarrow_\$ \{0,1\}\) \
5: \((\mathsf{ct}^*, \mathsf{K}_0^*) \leftarrow_\$ \mathsf{Encaps}_{\mathsf{AFS}}(\mathsf{cpk}^*)\) \
6: \(\mathsf{K}_1^* \leftarrow_\$ \mathcal{K}\) \
7: \((b', \mathsf{seed}_e') \leftarrow \mathcal{A}^{\mathcal{O}^{\mathsf{EKeyGen}}, \mathcal{O}^{\mathsf{Dec}_s}}(\mathsf{pk}_s^*, \mathsf{ct}^*, \mathsf{K}_b^*)\) \
8: \((\mathsf{pk}_e', \mathsf{sk}_e') \leftarrow \mathsf{EKeyGen}_{\mathsf{c}}(\mathsf{cpk}^*, \mathsf{seed}_e')\) \
9: \(\mathsf{pk}_s' \leftarrow \mathsf{ExtractPK}(\mathsf{cpk}^*, \mathsf{pk}_e')\) \
10: **if** \(\mathsf{pk}_s' \ne \mathsf{pk}_s^*\) : **abort** \
11: **return** \(b' ? = b\)

**Game** \(\mathsf{IND\text{-}ECPA}_{\mathsf{AFS\text{-}KEM}}(\mathcal{A})\)

1: \((\mathsf{pk}_s^*, \mathsf{sk}_s^*) \leftarrow_\$ \mathsf{SKeyGen}(1^\lambda)\) \
2: \(\mathsf{seed}_e^* \leftarrow_\$ \{0,1\}^\lambda\) \
3: \((\mathsf{pk}_e^*, \mathsf{sk}_e^*) \leftarrow \mathsf{EKeyGen}(\mathsf{pk}_s^*, \mathsf{seed}_e^*)\) \
4: \(\mathsf{cpk}^* \leftarrow \mathsf{CombPK}(\mathsf{pk}_s^*, \mathsf{pk}_e^*)\) \
5: \(\mathsf{csk}^* \leftarrow \mathsf{CombSK}(\mathsf{sk}_s^*, \mathsf{sk}_e^*)\) \
6: \(b \leftarrow_\$ \{0,1\}\) \
7: \((\mathsf{ct}^*, \mathsf{K}_0^*) \leftarrow_\$ \mathsf{Encaps}_{\mathsf{AFS}}(\mathsf{cpk}^*)\) \
8: \(\mathsf{K}_1^* \leftarrow_\$ \mathcal{K}\) \
9: \(b' \leftarrow \mathcal{A}(\mathsf{cpk}^*, \mathsf{pk}_s^*, \mathsf{pk}_e^*, \mathsf{sk}_s^*, \mathsf{ct}^*, \mathsf{K}_b^*)\) \
&emsp;**return** \(b' ? = b\)

\(\mathcal{O}^{\mathsf{EKeyGen}}()\)

1: \(\mathsf{seed} \leftarrow_\$ \{0,1\}^\lambda\) \
2: \((\mathsf{pk}_e, \mathsf{sk}_e) \leftarrow \mathsf{EKeyGen}(\mathsf{pk}_s^*, \mathsf{seed})\) \
3: \(\mathsf{cpk} \leftarrow \mathsf{CombPK}(\mathsf{pk}_s^*, \mathsf{pk}_e)\) \
4: \(\mathsf{L}_e \leftarrow \mathsf{L}_e \cup \{(\mathsf{cpk}, \mathsf{pk}_e, \mathsf{sk}_e, \mathsf{seed})\}\) \
5: **return** \((\mathsf{cpk}, \mathsf{pk}_e, \mathsf{sk}_e, \mathsf{seed})\)

\(\mathcal{O}^{\mathsf{Dec}_s}(\mathsf{cpk}, \mathsf{ct})\)

1: **if** \(\mathsf{ct} = \mathsf{ct}^* \wedge \mathsf{cpk} = \mathsf{cpk}^*\) : **return** \(\bot\) \
2: \(V := \{(\mathsf{pk}_e', \mathsf{sk}_e', \mathsf{seed}') \mid (\mathsf{cpk}, \mathsf{pk}_e', \mathsf{sk}_e', \mathsf{seed}') \in \mathsf{L}_e\}\) \
3: **if** \(\lvert V\rvert \ne 1\) : **return** \(\bot\) \
4: \((\mathsf{pk}_e', \mathsf{sk}_e', \mathsf{seed}') \leftarrow V\) \
5: \(\mathsf{csk} \leftarrow \mathsf{CombSK}(\mathsf{sk}_s^*, \mathsf{sk}_e')\) \
6: **return** \(\mathsf{Decaps}_{\mathsf{AFS}}(\mathsf{csk}, \mathsf{ct})\)

**Fig. 8.** IND-SCCA, IND-LCK-SCCA, and IND-ECPA security games for an AFS-KEM scheme

**\(\gamma\)-Spreadness of Ciphertexts.** An authenticated forward-secure KEM is said to satisfy \(\gamma\)-spreadness if, for any combined public key \(\mathsf{cpk} \in \mathcal{CPK}\) and any ciphertext \(\mathsf{ct}' \in \mathcal{CT}\), \(\Pr[\mathsf{ct} = \mathsf{ct}'] \le 2^{-\gamma}\), where \((\mathsf{ct}, K) \leftarrow_\$ \mathsf{Encaps}_{\mathsf{AFS}}(\mathsf{cpk})\).

Next, we define the security notions for our AFS-KEM. Specifically, we consider the notions of IND-SCCA, IND-LCK-SCCA, and IND-ECPA security, as shown in Fig. 8. Here, the prefix S (resp. E) indicates that the notion is defined with respect to the static (resp. ephemeral) public key. The LCK qualifier specifies whether the composite public key is formed from an honestly generated ephemeral key or from an adversarially chosen seed. Finally, CPA and CCA indicate whether the adversary is granted access to a decapsulation oracle.

In particular, the *legitimate-chosen-key static chosen-ciphertext* security (IND-LCK-SCCA) captures the following guarantee. Even when a ciphertext is generated under a maliciously chosen composite public key \(\mathsf{cpk}\), which is combined from the honest static public key \(\mathsf{pk}_s\) (which remains hidden from the adversary) and an adversarially generated ephemeral public key \(\mathsf{pk}_e' = \mathsf{EKeyGen}(\mathsf{cpk}, \mathsf{seed}')\) for some \(\mathsf{seed}'\) chosen by the adversary, the encapsulated KEM key \(K\) remains computationally indistinguishable from a uniformly random key, given the corresponding ciphertext \(\mathsf{ct}\).

**Definition 6.2 (IND-SCCA Security of AFS-KEM).** For an AFS-KEM scheme, consider the security game \(\mathsf{IND\text{-}SCCA}_{\mathsf{AFS\text{-}KEM}}\) defined in Fig. 8. The scheme is said to achieve IND-SCCA security if for any polynomial time adversary \(\mathcal{A}\) the following advantage is negligible in the security parameter \(\lambda\): \(\mathsf{Adv}^{\mathsf{IND\text{-}SCCA}}_{\mathsf{AFS\text{-}KEM}}(\mathcal{A}) := \left\lvert \Pr[\mathsf{IND\text{-}SCCA}_{\mathsf{AFS\text{-}KEM}}(\mathcal{A}) \Rightarrow 1] - \frac{1}{2} \right\rvert\).

**Definition 6.3 (IND-LCK-SCCA Security of AFS-KEM).** For an AFS-KEM scheme, consider the security game \(\mathsf{IND\text{-}LCK\text{-}SCCA}_{\mathsf{AFS\text{-}KEM}}\) defined in Fig. 8. The scheme is said to achieve IND-LCK-SCCA security if for any polynomial time adversary \(\mathcal{A}\) the following advantage is negligible in the security parameter \(\lambda\): \(\mathsf{Adv}^{\mathsf{IND\text{-}LCK\text{-}SCCA}}_{\mathsf{AFS\text{-}KEM}}(\mathcal{A}) := \left\lvert \Pr[\mathsf{IND\text{-}LCK\text{-}SCCA}_{\mathsf{AFS\text{-}KEM}}(\mathcal{A}) \Rightarrow 1] - \frac{1}{2} \right\rvert\).

**Definition 6.4 (IND-ECPA Security of AFS-KEM).** For an AFS-KEM scheme, consider the security game \(\mathsf{IND\text{-}ECPA}_{\mathsf{AFS\text{-}KEM}}\) defined in Fig. 8. The scheme is said to achieve IND-ECPA security if for any polynomial time adversary the following advantage is negligible in the security parameter \(\lambda\): \(\mathsf{Adv}^{\mathsf{IND\text{-}ECPA}}_{\mathsf{AFS\text{-}KEM}}(\mathcal{A}) := \left\lvert \Pr[\mathsf{IND\text{-}ECPA}_{\mathsf{AFS\text{-}KEM}}(\mathcal{A}) \Rightarrow 1] - \frac{1}{2} \right\rvert\).

<!-- PDF page 34 -->

**Game** \(\mathsf{Key\text{-}Coll}_{\mathsf{AFS\text{-}KEM}}(\mathcal{A})\)

1: \(g \leftarrow \mathcal{A}()\) \
2: \((\mathsf{pk}_s^*, \mathsf{sk}_s^*) \leftarrow_\$ \mathsf{SKeyGen}(1^\lambda)\) \
3: \(\mathsf{seed}_e^* \leftarrow_\$ \{0,1\}^\lambda\) \
4: \((\mathsf{pk}_e^*, \mathsf{sk}_e^*) \leftarrow \mathsf{EKeyGen}(\mathsf{pk}_s^*, \mathsf{seed}_e^*)\) \
5: \((\mathsf{cpk}^*, \mathsf{csk}^*) \leftarrow \mathsf{CombK}(\mathsf{pk}_s^*, \mathsf{sk}_s^*, \mathsf{pk}_e^*, \mathsf{sk}_e^*)\) \
6: **if** \(g = 1\) : \
7: &emsp;\(\mathsf{cpk}' \leftarrow \mathcal{A}(\mathsf{cpk}^*, \mathsf{pk}_s^*, \mathsf{sk}_s^*, \mathsf{seed}_e^*)\) \
8: &emsp;\((\mathsf{ct}', \mathsf{K}') \leftarrow_\$ \mathsf{Encaps}_{\mathsf{AFS}}(\mathsf{cpk}')\) \
9: &emsp;\(\mathsf{ct}^* \leftarrow \mathcal{A}(\mathsf{cpk}^*, \mathsf{pk}_s^*, \mathsf{sk}_s^*, \mathsf{seed}_e^*, \mathsf{ct}', \mathsf{K}')\) \
10: &emsp;**return** \([\mathsf{cpk}' \ne \mathsf{cpk}^*] \wedge [\mathsf{Decaps}_{\mathsf{AFS}}(\mathsf{csk}^*, \mathsf{ct}^*) = \mathsf{K}']\) \
11: **if** \(g = 2\) : \
12: &emsp;\((\mathsf{ct}^*, \mathsf{K}^*) \leftarrow_\$ \mathsf{Encaps}_{\mathsf{AFS}}(\mathsf{cpk}^*)\) \
13: &emsp;\(\mathsf{cpk}' \leftarrow \mathcal{A}(\mathsf{cpk}^*, \mathsf{pk}_s^*, \mathsf{sk}_s^*, \mathsf{seed}_e^*, \mathsf{ct}^*, \mathsf{K}^*)\) \
14: &emsp;\((\mathsf{ct}', \mathsf{K}') \leftarrow_\$ \mathsf{Encaps}_{\mathsf{AFS}}(\mathsf{cpk}')\) \
15: &emsp;\(\mathsf{dummy} \leftarrow \mathcal{A}(\mathsf{ct}', \mathsf{K}')\) \
16: &emsp;**return** \([\mathsf{K}' = \mathsf{K}^*]\) \
17: **if** \(g = 3\) : \
18: &emsp;\((\mathsf{ct}^*, \mathsf{K}^*) \leftarrow_\$ \mathsf{Encaps}_{\mathsf{AFS}}(\mathsf{cpk}^*)\) \
19: &emsp;\(\mathsf{ct}' \leftarrow \mathcal{A}(\mathsf{cpk}^*, \mathsf{pk}_s^*, \mathsf{sk}_s^*, \mathsf{seed}_e^*, \mathsf{ct}^*, \mathsf{K}^*)\) \
20: &emsp;**return** \([\mathsf{ct}' \ne \mathsf{ct}^*] \wedge [\mathsf{Decaps}_{\mathsf{AFS}}(\mathsf{csk}^*, \mathsf{ct}') = \mathsf{K}^*]\)

**Game** \(\mathsf{SPK\text{-}Bind}_{\mathsf{AFS\text{-}KEM}}(\mathcal{A})\)

1: \((\mathsf{pk}_s^*, \mathsf{sk}_s^*) \leftarrow_\$ \mathsf{SKeyGen}(1^\lambda)\) \
2: \((\overline{\mathsf{pk}}_s^*, \overline{\mathsf{sk}}_s^*) \leftarrow_\$ \mathsf{SKeyGen}(1^\lambda)\) \
3: \(\mathsf{seed}_e^* \leftarrow_\$ \{0,1\}^\lambda\) \
4: \((\mathsf{pk}_e^*, \mathsf{sk}_e^*) \leftarrow \mathsf{EKeyGen}(\mathsf{pk}_s^*, \mathsf{seed}_e^*)\) \
5: \(\mathsf{cpk}^* \leftarrow \mathsf{CombPK}(\mathsf{pk}_s^*, \mathsf{pk}_e^*)\) \
6: \(\mathsf{seed}' \leftarrow \mathcal{A}(\mathsf{cpk}^*, \mathsf{seed}_e^*, \mathsf{pk}_s^*, \mathsf{sk}_s^*, \overline{\mathsf{pk}}_s^*, \overline{\mathsf{sk}}_s^*)\) \
7: \((\mathsf{pk}_e', \mathsf{sk}_e') \leftarrow \mathsf{EKeyGen}_c(\mathsf{cpk}^*, \mathsf{seed}')\) \
8: \(\mathsf{pk}_s' \leftarrow \mathsf{ExtractPK}(\mathsf{cpk}^*, \mathsf{pk}_e')\) \
9: **return** \([\mathsf{pk}_s' = \overline{\mathsf{pk}}_s^*] \vee ([\mathsf{seed}' \ne \mathsf{seed}_e^*] \wedge [\mathsf{pk}_s' = \mathsf{pk}_s^*])\)

**Game** \(\mathsf{RSPK\text{-}Bind}_{\mathsf{AFS\text{-}KEM}}(\mathcal{A})\)

1: \((\mathsf{pk}_s^*, \mathsf{sk}_s^*) \leftarrow_\$ \mathsf{SKeyGen}(1^\lambda)\) \
2: \(\mathsf{cpk} \leftarrow \mathcal{A}(\mathsf{pk}_s^*, \mathsf{sk}_s^*)\) \
3: \(\mathsf{seed}_e \leftarrow_\$ \{0,1\}^\lambda\) \
4: \(\mathsf{dummy} \leftarrow \mathcal{A}(\mathsf{seed}_e)\) \
5: \((\mathsf{pk}_e, \mathsf{sk}_e) \leftarrow \mathsf{EKeyGen}_c(\mathsf{cpk}, \mathsf{seed}_e)\) \
6: \(\mathsf{pk}_s' \leftarrow \mathsf{ExtractPK}(\mathsf{cpk}, \mathsf{pk}_e)\) \
7: **return** \([\mathsf{pk}_s' = \mathsf{pk}_s^*]\)

**Fig. 9.** Security games defining the SPK-Bind, RSPK-Bind, and Key-Coll properties for an AFS-KEM scheme. In particular, in the Key-Coll game, the adversary can choose \(g \in \{1,2,3\}\). For \(g = 2\) in Key-Coll and RSPK-Bind, dummy denotes an output of \(\mathcal{A}\) that is discarded by the experiment, as it does not affect the game advantage. This step is included solely to support the simulation in the subsequent AKE security proof.

We now formalize three intrinsic binding properties of AFS-KEM required for our AKE analysis. These notions follow the general binding property for KEM introduced in [CDM24] and the C2PRI property defined in [BCD<sup>+</sup>24]. The first property, static public key binding (SPK-Bind), ensures that a composite public key uniquely determines its underlying static public key, and that adversarially chosen ephemeral seeds cannot be used to extract the original static key. The second property, randomized static public key binding (RSPK-Bind), guarantees that no adversary can use a randomly chosen ephemeral seed to extract the original static public key from a composite key. The third property, key-collision resistance (Key-Coll), ensures that it is computationally infeasible for an adversary to produce key collisions in any of the three attack scenarios captured by the Key-Coll game.

**Definition 6.5 (Static Public Key Binding of AFS-KEM).** For an AFS-KEM scheme, consider the security game \(\mathsf{SPK\text{-}Bind}_{\mathsf{AFS\text{-}KEM}}(\mathcal{A})\) defined in Fig. 9. The scheme is said to achieve SPK-Bind security if for any polynomial time adversary \(\mathcal{A}\), the following advantage is negligible in the security parameter \(\lambda\): \(\mathsf{Adv}^{\mathsf{SPK\text{-}Bind}}_{\mathsf{AFS\text{-}KEM}}(\mathcal{A}) := \Pr[\mathsf{SPK\text{-}Bind}_{\mathsf{AFS\text{-}KEM}}(\mathcal{A}) \Rightarrow 1]\).

**Definition 6.6 (RSPK-Bind of AFS-KEM).** For an AFS-KEM scheme, consider the security game \(\mathsf{RSPK\text{-}Bind}_{\mathsf{AFS\text{-}KEM}}(\mathcal{A})\) defined in Fig. 9. The scheme is said to achieve RSPK-Bind security if for any polynomial-time adversary \(\mathcal{A}\), the following advantage is negligible in the security parameter \(\lambda\): \(\mathsf{Adv}^{\mathsf{RSPK\text{-}Bind}}_{\mathsf{AFS\text{-}KEM}}(\mathcal{A}) := \Pr[\mathsf{RSPK\text{-}Bind}_{\mathsf{AFS\text{-}KEM}}(\mathcal{A}) \Rightarrow 1]\).

**Definition 6.7 (Key Collision Security of AFS-KEM).** For an AFS-KEM scheme, consider the security game \(\mathsf{Key\text{-}Coll}_{\mathsf{AFS\text{-}KEM}}(\mathcal{A})\) defined in Fig. 9. We say that the scheme achieves key-collision resistance if for any polynomial time adversary \(\mathcal{A}\), the following advantage is negligible in the security parameter \(\lambda\): \(\mathsf{Adv}^{\mathsf{Key\text{-}Coll}}_{\mathsf{AFS\text{-}KEM}}(\mathcal{A}) := \Pr[\mathsf{Key\text{-}Coll}_{\mathsf{AFS\text{-}KEM}}(\mathcal{A}) \Rightarrow 1]\).

<!-- PDF page 35 -->

### 6.2 Authenticated Forward-Secure PKE

Similar to AFS-KEM, an AFS-PKE combines a static key pair with an ephemeral key pair into a single *composite* public/secret key pair. The composite key material is then used by the encryption and decryption algorithms.

**Definition 6.8 (Authenticated Forward-Secure PKE).** An authenticated forward-secure public-key encryption scheme (AFS-PKE) over message space \(\mathcal{M}\) is a tuple of algorithms \(\varPi_{\mathsf{AFS\text{-}PKE}} = (\mathsf{SKeyGen}, \mathsf{EKeyGen}, \mathsf{EKeyGen}_{\mathsf{c}}, \mathsf{CombPK}, \mathsf{CombSK}, \mathsf{ExtractPK}, \mathsf{Enc}_{\mathsf{AFS}}, \mathsf{Dec}_{\mathsf{AFS}})\).

- \((\mathsf{pk}_s, \mathsf{sk}_s) \leftarrow_\$ \mathsf{SKeyGen}(1^\lambda)\): the long-term key-generation algorithm outputs a static key pair \((\mathsf{pk}_s, \mathsf{sk}_s) \in \mathcal{PK}_s \times \mathcal{SK}_s\).
- \((\mathsf{pk}_e, \mathsf{sk}_e) \leftarrow \mathsf{EKeyGen}(\mathsf{pk}_s, \mathsf{seed})\): the ephemeral key-generation algorithm takes as input the static public key \(\mathsf{pk}_s\) and a seed \(\mathsf{seed} \in \{0,1\}^\lambda\), and deterministically outputs an ephemeral key pair \((\mathsf{pk}_e, \mathsf{sk}_e) \in \mathcal{PK}_e \times \mathcal{SK}_e\).
- \((\mathsf{pk}_e, \mathsf{sk}_e) \leftarrow \mathsf{EKeyGen}_{\mathsf{c}}(\mathsf{cpk}, \mathsf{seed})\): the composite-key-based ephemeral key-generation algorithm takes as input the composite public key \(\mathsf{cpk}\) and a seed \(\mathsf{seed} \in \{0,1\}^\lambda\), and deterministically outputs an ephemeral key pair \((\mathsf{pk}_e, \mathsf{sk}_e) \in \mathcal{PK}_e \times \mathcal{SK}_e\).
- \(\mathsf{cpk} \leftarrow \mathsf{CombPK}(\mathsf{pk}_s, \mathsf{pk}_e)\): the public-key combination algorithm takes as input a static public key \(\mathsf{pk}_s\) and an ephemeral public key \(\mathsf{pk}_e\), and outputs a composite public key \(\mathsf{cpk}\).
- \(\mathsf{csk} \leftarrow \mathsf{CombSK}(\mathsf{sk}_s, \mathsf{sk}_e)\): the secret-key combination algorithm takes as input a static secret key \(\mathsf{sk}_s\) and an ephemeral secret key \(\mathsf{sk}_e\), and outputs a composite secret key \(\mathsf{csk}\). For notational convenience, we write \(\mathsf{CombK}(\mathsf{pk}_s, \mathsf{sk}_s, \mathsf{pk}_e, \mathsf{sk}_e) := (\mathsf{CombPK}(\mathsf{pk}_s, \mathsf{pk}_e), \mathsf{CombSK}(\mathsf{sk}_s, \mathsf{sk}_e))\).
- \(\mathsf{pk}_s \leftarrow \mathsf{ExtractPK}(\mathsf{cpk}, \mathsf{pk}_e)\): the public-key extraction algorithm takes as input a composite public key \(\mathsf{cpk}\) and an ephemeral public key \(\mathsf{pk}_e\), and deterministically outputs the corresponding static public key \(\mathsf{pk}_s\).
- \(\mathsf{ct} \leftarrow_\$ \mathsf{Enc}_{\mathsf{AFS}}(\mathsf{cpk}, m)\): the encryption algorithm takes as input the composite public key \(\mathsf{cpk}\) and a message \(m \in \mathcal{M}\), and outputs a ciphertext \(\mathsf{ct} \in \mathcal{CT}\). When necessary, we make the encryption randomness explicit by writing \(\mathsf{ct} \leftarrow \mathsf{Enc}_{\mathsf{AFS}}(\mathsf{cpk}, m; r)\), where \(r \leftarrow_\$ \mathcal{R}\) for a randomness space \(\mathcal{R}\).
- \(m' \leftarrow \mathsf{Dec}_{\mathsf{AFS}}(\mathsf{csk}, \mathsf{ct})\): the decryption algorithm takes as input the composite secret key \(\mathsf{csk}\) and a ciphertext \(\mathsf{ct} \in \mathcal{CT}\), and outputs either a message \(m' \in \mathcal{M}\) or the rejection symbol \(\bot\).

**Game** \(\mathsf{IND\text{-}S(E)CPA}_{\mathsf{AFS\text{-}PKE}}(\mathcal{A})\)

1: \((\mathsf{pk}_s^*, \mathsf{sk}_s^*) \leftarrow_\$ \mathsf{SKeyGen}(1^\lambda)\) \
2: \(\mathsf{seed}_e^* \leftarrow_\$ \{0,1\}^\lambda\) \
3: \((\mathsf{pk}_e^*, \mathsf{sk}_e^*) \leftarrow \mathsf{EKeyGen}(\mathsf{pk}_s^*, \mathsf{seed}_e^*)\) \
4: \(\mathsf{cpk}^* \leftarrow \mathsf{CombPK}(\mathsf{pk}_s^*, \mathsf{pk}_e^*)\) \
5: (dashed box) \((m_0, m_1) \leftarrow \mathcal{A}(\mathsf{cpk}^*, \mathsf{pk}_s^*, \mathsf{seed}_e^*)\) \
6: (solid box) \((m_0, m_1) \leftarrow \mathcal{A}(\mathsf{cpk}^*, \mathsf{pk}_s^*, \mathsf{pk}_e^*, \mathsf{sk}_s^*)\) \
7: \(b \leftarrow_\$ \{0,1\}\) \
8: \(\mathsf{ct}^* \leftarrow_\$ \mathsf{Enc}_{\mathsf{AFS}}(\mathsf{cpk}^*, m_b)\) \
9: (dashed box) \(b' \leftarrow \mathcal{A}(\mathsf{cpk}^*, \mathsf{pk}_s^*, \mathsf{seed}_e^*, \mathsf{ct}^*)\) \
10: (solid box) \(b' \leftarrow \mathcal{A}(\mathsf{cpk}^*, \mathsf{pk}_s^*, \mathsf{pk}_e^*, \mathsf{sk}_s^*, \mathsf{ct}^*)\) \
11: **return** \(b' ? = b\)

**Game** \(\mathsf{IND\text{-}LCK\text{-}SCPA}_{\mathsf{AFS\text{-}PKE}}(\mathcal{A})\)

1: \((\mathsf{pk}_s^*, \mathsf{sk}_s^*) \leftarrow_\$ \mathsf{SKeyGen}(1^\lambda)\) \
2: \((\mathsf{cpk}^*, m_0, m_1) \leftarrow \mathcal{A}(\mathsf{pk}_s^*)\) \
3: \(b \leftarrow_\$ \{0,1\}\) \
4: \(\mathsf{ct}^* \leftarrow_\$ \mathsf{Enc}_{\mathsf{AFS}}(\mathsf{cpk}^*, m_b)\) \
5: \((b', \mathsf{seed}_e') \leftarrow \mathcal{A}(\mathsf{pk}_s^*, \mathsf{ct}^*)\) \
6: \((\mathsf{pk}_e', \mathsf{sk}_e') \leftarrow \mathsf{EKeyGen}_{\mathsf{c}}(\mathsf{cpk}^*, \mathsf{seed}_e')\) \
7: \(\mathsf{pk}_s' \leftarrow \mathsf{ExtractPK}(\mathsf{cpk}^*, \mathsf{pk}_e')\) \
8: **if** \(\mathsf{pk}_s' \ne \mathsf{pk}_s^*\) : **abort** \
9: **return** \(b' ? = b\)

**Fig. 10.** The IND-ECPA, IND-SCPA, and IND-LCK-SCPA security games for AFS-PKE. Dashed boxes denote IND-SCPA, and solid boxes denote IND-ECPA.

**Correctness for AFS-PKE.** An AFS-PKE scheme \(\varPi_{\mathsf{AFS\text{-}PKE}}\) with message space \(\mathcal{M}\) is \(\delta\)-correct if \(\mathbb{E}\left[\max_{m \in \mathcal{M}} \Pr\left[\mathsf{Dec}_{\mathsf{AFS}}\big(\mathsf{csk}, \mathsf{Enc}_{\mathsf{AFS}}(\mathsf{cpk}, m)\big) \ne m\right]\right] \le \delta\), where the expectation is taken over the

<!-- PDF page 36 -->

randomness of \((\mathsf{pk}_s, \mathsf{sk}_s) \leftarrow_\$ \mathsf{SKeyGen}(1^\lambda)\), \(\mathsf{seed} \leftarrow_\$ \{0,1\}^\lambda\), \((\mathsf{pk}_e, \mathsf{sk}_e) \leftarrow \mathsf{EKeyGen}(\mathsf{pk}_s, \mathsf{seed})\), \(\mathsf{cpk} \leftarrow \mathsf{CombPK}(\mathsf{pk}_s, \mathsf{pk}_e)\), and \(\mathsf{csk} \leftarrow \mathsf{CombSK}(\mathsf{sk}_s, \mathsf{sk}_e)\).

**Min-Entropy of the Combined Public Key.** An AFS-PKE has combined public keys with min-entropy at least \(k\) if, for all \(\mathsf{pk}_s \in \mathcal{PK}_s\) and \(\mathsf{cpk}' \in \mathcal{CPK}\), \(\Pr_{\mathsf{seed} \leftarrow_\$ \{0,1\}^\lambda}[\mathsf{CombPK}(\mathsf{pk}_s, \mathsf{pk}_e) = \mathsf{cpk}'] \le 2^{-k}\), where \(\mathsf{pk}_e\) is generated as \((\mathsf{pk}_e, \mathsf{sk}_e) \leftarrow \mathsf{EKeyGen}(\mathsf{pk}_s, \mathsf{seed})\).

We define the security notions IND-ECPA, IND-SCPA, and IND-LCK-SCPA for AFS-PKE, as shown in Fig. 10. These notions parallel the corresponding security definitions of AFS-KEM, but are formulated in the PKE setting without decryption oracle access.

### 6.3 A General Construction of CCA-Secure AFS-KEM from CPA-Secure AFS-PKE

Based on a CPA-secure AFS-PKE scheme, a CCA-secure AFS-KEM can be constructed via the \(\mathsf{FO}_{\mathsf{AFS}}\) transformation defined below, following the general FO paradigm of [FO99, HHK17, DHK<sup>+</sup>21]. Our \(\mathsf{FO}_{\mathsf{AFS}}\) transformation takes as input an AFS-PKE scheme together with hash functions \(\mathsf{H} : \{0,1\}^* \to \mathcal{K}\), \(\mathsf{G} : \{0,1\}^* \to \mathcal{R}\), and \(\mathsf{H}_{\mathsf{rej}} : \{0,1\}^* \to \mathcal{K}\), and outputs an AFS-KEM as described in Fig. 11. In our FO-transformed construction, the decapsulation algorithm additionally takes the combined public key \(\mathsf{cpk}\) as input, and \(\mathsf{cpk}\) is used to derive both the encapsulated key and the implicit-rejection keys.

In particular, the \(\mathsf{FO}_{\mathsf{AFS}}\) transformation enhances the security of the underlying PKE scheme \(\varPi_{\mathsf{AFS\text{-}PKE}}\) by lifting its IND-LCK-SCPA/IND-SCPA and IND-ECPA security to IND-LCK-SCCA/IND-SCCA and IND-ECPA security, respectively. Theorem 6.9 summarizes the resulting security guarantees of the \(\mathsf{FO}_{\mathsf{AFS}}\) transformation in both the ROM and the QROM. Notably, the proof follows the standard techniques used in prior analyses of FO-based KEM constructions [HHK17, JZC<sup>+</sup>18, JZM19, BHH<sup>+</sup>19, DHK<sup>+</sup>21].

\(\mathsf{SKeyGen}(1^\lambda)\)

1: \(s \leftarrow_\$ \{0,1\}^\lambda\) \
2: \((\mathsf{pk}_s', \mathsf{sk}_s') \leftarrow_\$ \mathsf{SKeyGen}'(1^\lambda)\) \
3: \(\mathsf{sk}_s \leftarrow (\mathsf{sk}_s', s),\ \mathsf{pk}_s \leftarrow \mathsf{pk}_s'\) \
4: **return** \((\mathsf{pk}_s, \mathsf{sk}_s)\)

\(\mathsf{EKeyGen}(\mathsf{pk}_s, \mathsf{seed})\)

1: \((\mathsf{pk}_e, \mathsf{sk}_e) \leftarrow \mathsf{EKeyGen}'(\mathsf{pk}_s, \mathsf{seed})\) \
2: **return** \((\mathsf{pk}_e, \mathsf{sk}_e)\)

\(\mathsf{EKeyGen}_{\mathsf{c}}(\mathsf{cpk}, \mathsf{seed})\)

1: \((\mathsf{pk}_e, \mathsf{sk}_e) \leftarrow \mathsf{EKeyGen}_{\mathsf{c}}'(\mathsf{cpk}, \mathsf{seed})\) \
2: **return** \((\mathsf{pk}_e, \mathsf{sk}_e)\)

\(\mathsf{ExtractPK}(\mathsf{cpk}, \mathsf{pk}_e)\)

1: \(\mathsf{pk}_s \leftarrow \mathsf{ExtractPK}'(\mathsf{cpk}, \mathsf{pk}_e)\) \
2: **return** \(\mathsf{pk}_s\)

\(\mathsf{CombPK}(\mathsf{pk}_s, \mathsf{pk}_e)\)

1: \(\mathsf{cpk} \leftarrow \mathsf{CombPK}'(\mathsf{pk}_s, \mathsf{pk}_e)\) \
2: **return** \(\mathsf{cpk}\)

\(\mathsf{CombSK}(\mathsf{sk}_s, \mathsf{sk}_e)\)

1: **parse** \((\mathsf{sk}_s', s) \leftarrow \mathsf{sk}_s\) \
2: \(\mathsf{csk}' \leftarrow \mathsf{CombSK}'(\mathsf{sk}_s', \mathsf{sk}_e)\) \
3: \(\mathsf{csk} \leftarrow (\mathsf{csk}', s)\) \
4: **return** \(\mathsf{csk}\)

\(\mathsf{Encaps}_{\mathsf{AFS}}(\mathsf{cpk})\)

1: \(m \leftarrow_\$ \mathcal{M}\) \
2: \(K \leftarrow \mathsf{H}(\mathsf{cpk}, m)\) \
3: \(r \leftarrow \mathsf{G}(\mathsf{cpk}, m)\) \
4: \(\mathsf{ct} \leftarrow \mathsf{Enc}_{\mathsf{AFS}}(\mathsf{cpk}, m; r)\) \
5: **return** \((\mathsf{ct}, K)\)

\(\mathsf{Decaps}_{\mathsf{AFS}}(\mathsf{cpk}, \mathsf{csk}, \mathsf{ct})\)

1: **parse** \((\mathsf{csk}', s) \leftarrow \mathsf{csk}\) \
2: \(m' \leftarrow \mathsf{Dec}_{\mathsf{AFS}}(\mathsf{csk}', \mathsf{ct})\) \
3: \(K \leftarrow \mathsf{H}(\mathsf{cpk}, m')\) \
4: \(r \leftarrow \mathsf{G}(\mathsf{cpk}, m')\) \
5: \(\tilde{K} \leftarrow \mathsf{H}_{\mathsf{rej}}(\mathsf{cpk}, s, \mathsf{ct})\) \
6: **if** \(m' = \bot\) **or** \(\mathsf{Enc}_{\mathsf{AFS}}(\mathsf{cpk}, m'; r) \ne \mathsf{ct}\) : \
7: &emsp;**return** \(\tilde{K}\) \
8: **return** \(K\)

**Fig. 11.** Our \(\mathsf{FO}_{\mathsf{AFS}}\) transform for constructing an AFS-KEM \(\varPi_{\mathsf{AFS\text{-}KEM}} = (\mathsf{SKeyGen}, \mathsf{EKeyGen}, \mathsf{EKeyGen}_{\mathsf{c}}, \mathsf{CombPK}, \mathsf{CombSK}, \mathsf{ExtractPK}, \mathsf{Encaps}_{\mathsf{AFS}}, \mathsf{Decaps}_{\mathsf{AFS}})\) from an AFS-PKE scheme \(\varPi_{\mathsf{AFS\text{-}PKE}} = (\mathsf{SKeyGen}', \mathsf{EKeyGen}', \mathsf{EKeyGen}'_{\mathsf{c}}, \mathsf{CombPK}', \mathsf{CombSK}', \mathsf{ExtractPK}', \mathsf{Enc}_{\mathsf{AFS}}, \mathsf{Dec}_{\mathsf{AFS}})\).

**Theorem 6.9 (\(\mathsf{FO}_{\mathsf{AFS}}\) transform in the ROM and QROM).** Let \(\varPi_{\mathsf{AFS\text{-}KEM}}\) denote the AFS-KEM scheme obtained by applying the \(\mathsf{FO}_{\mathsf{AFS}}\) transformation of Fig. 11 to an underlying \(\delta\)-correct AFS-PKE scheme \(\varPi_{\mathsf{AFS\text{-}PKE}}\) over message space \(\mathcal{M}\). Let \(\mathsf{H}\), \(\mathsf{G}\), and \(\mathsf{H}_{\mathsf{rej}}\) be modeled as random oracles. Assume that the composite public keys generated in \(\varPi_{\mathsf{AFS\text{-}PKE}}\) have min-entropy at least \(k\). For any adversary \(\mathcal{A}\) against the IND-LCK-SCCA security of \(\varPi_{\mathsf{AFS\text{-}KEM}}\) (resp. its IND-SCCA or IND-ECPA security) that makes at most \(q_{\mathsf{D}}\) queries to \(\mathcal{O}^{\mathsf{Dec}_s}\), at most \(q_{\mathsf{E}}\) queries to \(\mathcal{O}^{\mathsf{EKeyGen}}\), and at most \(q_{\mathsf{H}}\), \(q_{\mathsf{G}}\), and \(q_{\mathsf{H}_{\mathsf{rej}}}\)

<!-- PDF page 37 -->

queries to \(\mathsf{H}\), \(\mathsf{G}\), and \(\mathsf{H}_{\mathsf{rej}}\), respectively, there exists an adversary \(\mathcal{B}\) such that

\[
\begin{aligned}
\mathsf{Adv}^{\mathsf{IND\text{-}LCK\text{-}SCCA}}_{\varPi_{\mathsf{AFS\text{-}KEM}}}(\mathcal{A}) &\le 2\,\mathsf{Adv}^{\mathsf{IND\text{-}LCK\text{-}SCPA}}_{\varPi_{\mathsf{AFS\text{-}PKE}}}(\mathcal{B}) + \alpha, \\
\mathsf{Adv}^{\mathsf{IND\text{-}SCCA}}_{\varPi_{\mathsf{AFS\text{-}KEM}}}(\mathcal{A}) &\le 2\,\mathsf{Adv}^{\mathsf{IND\text{-}SCPA}}_{\varPi_{\mathsf{AFS\text{-}PKE}}}(\mathcal{B}) + \alpha, \\
\mathsf{Adv}^{\mathsf{IND\text{-}ECPA}}_{\varPi_{\mathsf{AFS\text{-}KEM}}}(\mathcal{A}) &\le 2\,\mathsf{Adv}^{\mathsf{IND\text{-}ECPA}}_{\varPi_{\mathsf{AFS\text{-}PKE}}}(\mathcal{B}) + \frac{2\,(q_{\mathsf{H}} + q_{\mathsf{G}})}{\lvert\mathcal{M}\rvert} .
\end{aligned}
\]

If \(\mathsf{H}\), \(\mathsf{G}\), and \(\mathsf{H}_{\mathsf{rej}}\) are modeled as quantum-accessible random oracles and \(\mathcal{A}\) makes at most \(q_{\mathsf{H}}\), \(q_{\mathsf{G}}\), \(q_{\mathsf{H}_{\mathsf{rej}}}\) (quantum) queries to \(\mathsf{H}\), \(\mathsf{G}\), and \(\mathsf{H}_{\mathsf{rej}}\), respectively, then there exists an adversary \(\mathcal{B}\) such that

\[
\begin{aligned}
\mathsf{Adv}^{\mathsf{IND\text{-}LCK\text{-}SCCA}}_{\varPi_{\mathsf{AFS\text{-}KEM}}}(\mathcal{A}) &\le 2\sqrt{\hat{q}\left(2\,\mathsf{Adv}^{\mathsf{IND\text{-}LCK\text{-}SCPA}}_{\varPi_{\mathsf{AFS\text{-}PKE}}}(\mathcal{B}) + 4\,(q_{\mathsf{G}} + q_{\mathsf{H}} + q_{\mathsf{D}})/\lvert\mathcal{M}\rvert\right)} + \beta, \\
\mathsf{Adv}^{\mathsf{IND\text{-}SCCA}}_{\varPi_{\mathsf{AFS\text{-}KEM}}}(\mathcal{A}) &\le 2\sqrt{\hat{q}\left(2\,\mathsf{Adv}^{\mathsf{IND\text{-}SCPA}}_{\varPi_{\mathsf{AFS\text{-}PKE}}}(\mathcal{B}) + 4\,(q_{\mathsf{G}} + q_{\mathsf{H}} + q_{\mathsf{D}})/\lvert\mathcal{M}\rvert\right)} + \beta, \\
\mathsf{Adv}^{\mathsf{IND\text{-}ECPA}}_{\varPi_{\mathsf{AFS\text{-}KEM}}}(\mathcal{A}) &\le 2\sqrt{\hat{q}_{\mathsf{ECPA}}\left(2\,\mathsf{Adv}^{\mathsf{IND\text{-}ECPA}}_{\varPi_{\mathsf{AFS\text{-}PKE}}}(\mathcal{B}) + 4\,(q_{\mathsf{G}} + q_{\mathsf{H}})/\lvert\mathcal{M}\rvert\right)} .
\end{aligned}
\]

Here \(\hat{q} = q_{\mathsf{H}} + q_{\mathsf{G}} + q_{\mathsf{D}} + 1\), \(\hat{q}_{\mathsf{ECPA}} = q_{\mathsf{H}} + q_{\mathsf{G}} + 1\), \(\alpha = 2\,(q_{\mathsf{H}} + q_{\mathsf{G}} + q_{\mathsf{D}})\,\lvert\mathcal{M}\rvert^{-1} + q_{\mathsf{H}_{\mathsf{rej}}}\,2^{-\lambda} + (q_{\mathsf{E}} + 1)^2\,2^{-k} + (q_{\mathsf{D}} + q_{\mathsf{G}} + q_{\mathsf{H}})\,\delta\), and \(\beta = (q_{\mathsf{E}} + 1)^2 2^{-k} + 2q_{\mathsf{H}_{\mathsf{rej}}}2^{-\lambda/2} + 16(q_{\mathsf{E}} + 1)\delta\,(q_{\mathsf{G}} + q_{\mathsf{H}} + q_{\mathsf{D}} + 1)^2\).

### 6.4 Security Analysis in the Random Oracle Model.

**Security Analysis for IND-LCK-SCCA in the ROM.**

*Proof.* We proceed with a sequence of games, which are given in detail in Fig. 12.

**Game** \(G_0\). Game \(G_0\) is the original IND-LCK-SCCA security game. Hence,

\[
\mathsf{Adv}^{\mathsf{IND\text{-}LCK\text{-}SCCA}}_{\varPi_{\mathsf{KEM}}}(\mathcal{A}) = \left\lvert \Pr[G_0^{\mathcal{A}} \Rightarrow 1] - \frac{1}{2} \right\rvert .
\]

**Game** \(G_1\). In this game, we abort if a collision occurs among the combined public keys \(\mathsf{cpk}\) in \(\mathsf{L}_e\). Conditioned on no abort, each \(\mathsf{cpk}\) corresponds to at most one entry in the list \(\mathsf{L}_e\), and hence we have \(\lvert V\rvert \le 1\) in \(\mathcal{O}^{\mathsf{Dec}_s}\). By the \(k\)-min-entropy of the combined public key \(\mathsf{cpk}\), the collision probability is at most \(q_E^2/2^k\). Games \(G_0\) and \(G_1\) are identical until such a collision occurs, therefore,

\[
\left\lvert \Pr[G_0^{\mathcal{A}} \Rightarrow 1] - \Pr[G_1^{\mathcal{A}} \Rightarrow 1] \right\rvert \le \frac{q_E^2}{2^k} .
\]

**Game** \(G_2\). We replace \(\mathsf{H}_{\mathsf{rej}}\) inside \(\mathcal{O}^{\mathsf{Dec}_s}\) by a new internal random oracle \(\overline{\mathsf{H}}_{\mathsf{rej}}(\mathsf{cpk}, \mathsf{ct})\) that does not take the secret \(s^*\) as input. This modification is indistinguishable to \(\mathcal{A}\) unless \(\mathcal{A}\) queries the random oracle \(\mathsf{H}_{\mathsf{rej}}\) on an input containing \(s^*\). Since \(s^* \leftarrow_\$ \{0,1\}^\lambda\) is hidden from \(\mathcal{A}\), we obtain

\[
\left\lvert \Pr[G_1^{\mathcal{A}} \Rightarrow 1] - \Pr[G_2^{\mathcal{A}} \Rightarrow 1] \right\rvert \le \frac{q_{\mathsf{H}_{\mathsf{rej}}}}{2^\lambda} .
\]

**Game** \(G_3\). In this game, we simulate the decapsulation oracle \(\mathcal{O}^{\mathsf{Dec}_s}\) without using the secret key \(\mathsf{sk}_s^*\). Specifically, we only rely on \(\overline{\mathsf{H}}_{\mathsf{rej}}\) in \(\mathcal{O}^{\mathsf{Dec}_s}\) and patch the random oracle \(\mathsf{H}\) as shown in Fig. 12. Note that if AFS-PKE were perfectly correct, then the random oracle patching would also be perfectly correct, and therefore the two games would look identical in \(\mathcal{A}\)’s view.

We define the event \(\mathsf{CORR}\) that \(\mathcal{A}\) queries \(\mathsf{G}(\mathsf{cpk}, m)\) for some tuple \((\mathsf{cpk}, \mathsf{pk}_e', \mathsf{sk}_e', \mathsf{seed}') \in \mathsf{L}_e\) such that a correctness error is induced. That is, we have \(m \ne \mathsf{Dec}_{\mathsf{AFS}}(\mathsf{csk}, \mathsf{ct})\). where \(\mathsf{ct} = \mathsf{Enc}_{\mathsf{AFS}}(\mathsf{cpk}, m; \mathsf{G}(\mathsf{cpk}, m))\) and \(\mathsf{csk} \leftarrow \mathsf{CombSK}'(\mathsf{sk}_s^*, \mathsf{sk}_e')\), Since there are at most \((q_D + q_G + q_H)\) explicit and implicit queries to \(\mathsf{G}\), and AFS-PKE is \(\delta\)-correct, we have \(\Pr[\mathsf{CORR}] \le (q_D + q_G + q_H)\delta\).

Next, we show that when the \(\mathsf{CORR}\) event does not occur, \(G_2\) and \(G_3\) are identical. That is \(\left\lvert \Pr[G_2^{\mathcal{A}} \Rightarrow 1] - \Pr[G_3^{\mathcal{A}} \Rightarrow 1] \right\rvert \le \Pr[\mathsf{CORR}]\). Consider a query \(\mathcal{O}^{\mathsf{Dec}_s}(\mathsf{cpk}, \mathsf{ct})\) such that there exist \(\mathsf{pk}_e', \mathsf{sk}_e', \mathsf{seed}'\) with \((\mathsf{cpk}, \mathsf{pk}_e', \mathsf{sk}_e', \mathsf{seed}') \in \mathsf{L}_e\). Notably, if such a tuple does not exist, then \(\mathcal{O}^{\mathsf{Dec}_s}(\mathsf{cpk}, \mathsf{ct})\) return \(\bot\) in both \(G_2\) and \(G_3\). Moreover, let \(\mathsf{csk} \leftarrow \mathsf{CombSK}'(\mathsf{sk}_s^*, \mathsf{sk}_e')\) and define \(m' := \mathsf{Dec}_{\mathsf{AFS}}(\mathsf{csk}, \mathsf{ct})\) and \(\mathsf{ct}' = \mathsf{Enc}_{\mathsf{AFS}}(\mathsf{cpk}, m'; \mathsf{G}(\mathsf{cpk}, m'))\). Consider the following cases.

<!-- PDF page 38 -->

**IND-LCK-SCCA Game** \(G_0\)-\(G_3\)

1: \((\mathsf{pk}_s^*, \mathsf{sk}_s^*) \leftarrow_\$ \mathsf{SKeyGen}'(1^\lambda)\) \
2: \(s^* \leftarrow_\$ \{0,1\}^\lambda,\ \mathsf{L}_e := \emptyset,\ b \leftarrow_\$ \{0,1\}\) \
3: \(\mathsf{Oracles} = \{\mathcal{O}^{\mathsf{EKeyGen}}, \mathcal{O}^{\mathsf{Dec}_s}, \mathsf{H}, \mathsf{H}_{\mathsf{rej}}, \mathsf{G}\}\) \
4: \(\mathsf{cpk}^* \leftarrow \mathcal{A}^{\mathsf{Oracles}}(\mathsf{pk}_s^*)\) \
5: \(m^* \leftarrow_\$ \mathcal{M}\) \
6: \(\mathsf{K}_0^* \leftarrow \mathsf{H}(\mathsf{cpk}^*, m^*)\) \
7: \(r^* \leftarrow \mathsf{G}(\mathsf{cpk}^*, m^*)\) \
8: \(\mathsf{ct}^* \leftarrow \mathsf{Enc}_{\mathsf{AFS}}(\mathsf{cpk}^*, m^*; r^*)\) \
9: \(\mathsf{K}_1^* \leftarrow_\$ \mathcal{K}\) \
10: \((b', \mathsf{seed}_e') \leftarrow \mathcal{A}^{\mathsf{Oracles}}(\mathsf{pk}_s^*, \mathsf{ct}^*, \mathsf{K}_b^*)\) \
11: \((\mathsf{pk}_e', \mathsf{sk}_e') \leftarrow \mathsf{EKeyGen}_{\mathsf{c}}'(\mathsf{cpk}^*, \mathsf{seed}_e')\) \
12: \(\mathsf{pk}_s' \leftarrow \mathsf{ExtractPK}'(\mathsf{cpk}^*, \mathsf{pk}_e')\) \
13: **if** \(\mathsf{pk}_s' \ne \mathsf{pk}_s^*\) : **abort** \
14: **return** \(b' ? = b\)

\(\mathcal{O}^{\mathsf{EKeyGen}}()\)

1: \(\mathsf{seed} \leftarrow_\$ \{0,1\}^\lambda\) \
2: \((\mathsf{pk}_e, \mathsf{sk}_e) \leftarrow \mathsf{EKeyGen}'(\mathsf{pk}_s^*, \mathsf{seed})\) \
3: \(\mathsf{cpk} \leftarrow \mathsf{CombPK}'(\mathsf{pk}_s^*, \mathsf{pk}_e)\) \
4: **if** \(\exists\, (\mathsf{cpk}, \cdot, \cdot, \cdot) \in \mathsf{L}_e\) : // \(\qquad\) \(//G_1\) \
5: &emsp;\(\mathsf{COLL} \leftarrow\) **true** \(\qquad\) \(//G_1\) \
6: &emsp;**abort**// \(\qquad\) \(//G_1\) \
7: \(\mathsf{L}_e \leftarrow \mathsf{L}_e \cup \{(\mathsf{cpk}, \mathsf{pk}_e, \mathsf{sk}_e, \mathsf{seed})\}\) \
8: **return** \((\mathsf{cpk}, \mathsf{pk}_e, \mathsf{sk}_e, \mathsf{seed})\)

\(\mathsf{H}_{\mathsf{rej}}, \mathsf{G}\)

1: Random oracles

\(\mathcal{O}^{\mathsf{Dec}_s}(\mathsf{cpk}, \mathsf{ct})\)

1: **if** \(\mathsf{ct} = \mathsf{ct}^* \wedge \mathsf{cpk} = \mathsf{cpk}^*\) : **return** \(\bot\) \
2: \(V := \{(\mathsf{pk}_e', \mathsf{sk}_e', \mathsf{seed}') \mid (\mathsf{cpk}, \mathsf{pk}_e', \mathsf{sk}_e', \mathsf{seed}') \in \mathsf{L}_e\}\) \
3: **if** \(\lvert V\rvert \ne 1\) : **return** \(\bot\) \
4: \((\mathsf{pk}_e', \mathsf{sk}_e', \mathsf{seed}') \leftarrow V\) \
5: \(\tilde{K} \leftarrow \mathsf{H}_{\mathsf{rej}}(\mathsf{cpk}, s^*, \mathsf{ct})\) \(\qquad\) \(//G_0, G_1\) \
6: \(\tilde{K} \leftarrow \overline{\mathsf{H}}_{\mathsf{rej}}(\mathsf{cpk}, \mathsf{ct})\) \(\qquad\) \(//G_2, G_3\) \
7: **return** \(\tilde{K}\) \(\qquad\) \(//G_3\) \
8: \(\mathsf{csk} \leftarrow \mathsf{CombSK}'(\mathsf{sk}_s^*, \mathsf{sk}_e')\) \
9: \(m' \leftarrow \mathsf{Dec}_{\mathsf{AFS}}(\mathsf{csk}, \mathsf{ct})\) \
10: \(K \leftarrow \mathsf{H}(\mathsf{cpk}, m')\) \
11: \(r \leftarrow \mathsf{G}(\mathsf{cpk}, m')\) \
12: **if** \(m' = \bot\) **or** \(\mathsf{Enc}_{\mathsf{AFS}}(\mathsf{cpk}, m'; r) \ne \mathsf{ct}\) : \
13: &emsp;**return** \(\tilde{K}\) \
14: **return** \(K\) \
15:

\(\mathsf{H}(\mathsf{cpk}, m)\)

1: **if** \(\exists K : (\mathsf{cpk}, m, K) \in \mathsf{L}_{\mathsf{H}}\) : **return** \(K\) \
2: \(K \leftarrow_\$ \mathcal{K}\) \
3: **if** \(\exists\, \mathsf{pk}_e', \mathsf{sk}_e', \mathsf{seed}' : (\mathsf{cpk}, \mathsf{pk}_e', \mathsf{sk}_e', \mathsf{seed}') \in \mathsf{L}_e\) : \(\qquad\) \(//G_3\) \
4: &emsp;\(\mathsf{ct}' \leftarrow \mathsf{Enc}_{\mathsf{AFS}}(\mathsf{cpk}, m; \mathsf{G}(\mathsf{cpk}, m))\) \(\qquad\) \(//G_3\) \
5: &emsp;\(K \leftarrow \overline{\mathsf{H}}_{\mathsf{rej}}(\mathsf{cpk}, \mathsf{ct}')\) \(\qquad\) \(//G_3\) \
6: \(\mathsf{L}_{\mathsf{H}} \leftarrow \mathsf{L}_{\mathsf{H}} \cup \{(\mathsf{cpk}, m, K)\}\) \
7: **return** \(K\)

**Fig. 12.** Games \(G_0\)-\(G_3\) for the proof of IND-LCK-SCCA security in the ROM

- Case 1: \(m' = \bot\). \(\mathsf{H}\) is never called on \(m' = \bot\), and hence \(\mathcal{O}^{\mathsf{Dec}_s}(\mathsf{cpk}, \mathsf{ct}) = \overline{\mathsf{H}}_{\mathsf{rej}}(\mathsf{cpk}, \mathsf{ct})\) has the same distribution in both \(G_2\) and \(G_3\).
- Case 2: \(m' \ne \bot \wedge \mathsf{ct} \ne \mathsf{ct}'\). Both games return \(\overline{\mathsf{H}}_{\mathsf{rej}}(\mathsf{cpk}, \mathsf{ct})\). The only way for \(\mathcal{A}\) to detect a difference between the two games is to make a query \(\mathsf{H}(\mathsf{cpk}, m)\) such that \(\mathsf{Enc}_{\mathsf{AFS}}(\mathsf{cpk}, m; \mathsf{G}(\mathsf{cpk}, m)) = \mathsf{ct}\). Notably, in \(G_3\) \(\mathsf{H}(\mathsf{cpk}, m)\) would return the same key as in \(\mathcal{O}^{\mathsf{Dec}_s}(\mathsf{cpk}, \mathsf{ct})\), whereas in \(G_2\) the two keys would be independent. Since \(\mathsf{ct} \ne \mathsf{ct}'\), we also have \(m \ne m'\). Therefore, such a query implies that the \(\mathsf{CORR}\) event occurs.
- Case 3: \(m' \ne \bot\ \wedge\ \mathsf{ct} = \mathsf{ct}'\). In Game \(G_2\) we have \(\mathcal{O}^{\mathsf{Dec}_s}(\mathsf{cpk}, \mathsf{ct}) = \mathsf{H}(\mathsf{cpk}, m')\). In Game \(G_3\) we have \(\mathcal{O}^{\mathsf{Dec}_s}(\mathsf{cpk}, \mathsf{ct}) = \mathsf{H}(\mathsf{cpk}, m)\) for all \(m\) that deterministically encrypt to the same \(\mathsf{ct}\). The only way for \(\mathcal{A}\) to detect a difference between the two games is to query \(\mathsf{H}\) on some value \(m \ne m'\) that also deterministically encrypts to the same \(\mathsf{ct}\). But this also implies that the \(\mathsf{CORR}\) event occurs.

Combining all the analyses we have,

\[
\left\lvert \Pr[G_2^{\mathcal{A}} \Rightarrow 1] - \Pr[G_3^{\mathcal{A}} \Rightarrow 1] \right\rvert \le (q_{\mathsf{D}} + q_{\mathsf{G}} + q_{\mathsf{H}})\delta .
\]

**Game** \(G_4\). We replace \(\mathsf{K}_0^*\) and \(r^*\) with uniformly random values and define the event \(\mathsf{QUERY}\) that \(\mathcal{A}\) queries either \(\mathsf{H}(\mathsf{cpk}^*, m^*)\) or \(\mathsf{G}(\mathsf{cpk}^*, m^*)\). If \(\mathsf{QUERY}\) does not occur, then Games \(G_3\) and \(G_4\) are identical. Hence,

\[
\left\lvert \Pr[G_3^{\mathcal{A}} \Rightarrow 1] - \Pr[G_4^{\mathcal{A}} \Rightarrow 1] \right\rvert \le \Pr[\mathsf{QUERY} : G_4] .
\]

In Game \(G_4\), the bit \(b\) is independent of the adversary’s view, and thus

\[
\Pr[G_4^{\mathcal{A}} \Rightarrow 1] = 1/2 .
\]

<!-- PDF page 39 -->

To bound \(\Pr[\mathsf{QUERY} : G_4]\), we construct an adversary \(\mathcal{B}\) against the \(\mathsf{IND\text{-}LCK\text{-}SCPA}\) security of \(\varPi_{\mathsf{AFS\text{-}PKE}}\). Adversary \(\mathcal{B}\) receives \(\mathsf{pk}_s^*\) from its challenger and forwards it to \(\mathcal{A}\). When \(\mathcal{A}\) outputs \(\mathsf{cpk}^*\), adversary \(\mathcal{B}\) submits it together with two random messages \(m_0^*, m_1^* \leftarrow_\$ \mathcal{M}\) to its challenger and receives a challenge ciphertext \(\mathsf{ct}_b^*\). Then adversary \(\mathcal{B}\) perfectly simulates Game \(G_4\) for \(\mathcal{A}\) by embedding \(\mathsf{ct}^* = \mathsf{ct}_b^*\). When \(\mathcal{B}\) receives \(\mathsf{seed}_e'\) from \(\mathcal{A}\), \(\mathcal{B}\) records that value for later output.

If \(\mathcal{A}\) queries \(\mathsf{H}(\mathsf{cpk}^*, m_{b'}^*)\) or \(\mathsf{G}(\mathsf{cpk}^*, m_{b'}^*)\), adversary \(\mathcal{B}\) eventually outputs \((b', \mathsf{seed}_e')\). Otherwise, \(\mathcal{B}\) outputs a random bit and \(\mathsf{seed}_e'\). Notably, if Game \(G_4\) does not abort, then \(\mathsf{seed}_e'\) is a valid output for \(\mathcal{B}\). Since \(m_{1-b}^*\) is information-theoretically hidden, the probability that \(\mathcal{A}\) queries \(m_{1-b}^*\) is at most \((q_{\mathsf{H}} + q_{\mathsf{G}} + q_{\mathsf{D}})/\lvert\mathcal{M}\rvert\). Assume that this is not the case. We have

\[
\begin{aligned}
\mathsf{Adv}^{\mathsf{IND\text{-}LCK\text{-}SCPA}}_{\varPi_{\mathsf{AFS\text{-}PKE}}}(\mathcal{B}) + \frac{q_{\mathsf{H}} + q_{\mathsf{G}} + q_{\mathsf{D}}}{\lvert\mathcal{M}\rvert} &\ge \left\lvert \Pr[b = b'] - \frac{1}{2} \right\rvert \\
&= \left\lvert \Pr[\mathsf{QUERY} : G_4] + \frac{1}{2}\Pr[\neg\,\mathsf{QUERY} : G_4] - \frac{1}{2} \right\rvert \\
&= \frac{1}{2}\Pr[\mathsf{QUERY} : G_4] .
\end{aligned}
\]

Therefore, \(\Pr[\mathsf{QUERY} : G_4] \le 2\left(\mathsf{Adv}^{\mathsf{IND\text{-}LCK\text{-}SCPA}}_{\varPi_{\mathsf{AFS\text{-}PKE}}}(\mathcal{B}) + \frac{q_{\mathsf{H}} + q_{\mathsf{G}} + q_{\mathsf{D}}}{\lvert\mathcal{M}\rvert}\right)\).

Combining all the bounds completes the proof. \(\square\)

**Security Analysis for IND-SCCA in the ROM.**

*Proof.* Since the proof closely follows the analysis of IND-LCK-SCCA in the ROM, we only highlight the differences and omit repeated arguments.

Game \(G_0\) is the original IND-SCCA security game, i.e., \(\mathsf{Adv}^{\mathsf{IND\text{-}SCCA}}_{\varPi_{\mathsf{AFS\text{-}KEM}}}(\mathcal{A}) = \left\lvert \Pr[G_0^{\mathcal{A}} \Rightarrow 1] - \frac{1}{2} \right\rvert\). Games \(G_1\)–\(G_4\) follow the same sequence of transformations as in the IND-LCK-SCCA proof in the ROM. Specifically, in \(G_1\) we abort if a collision for \(\mathsf{cpk}\) occurs in \(\mathsf{L}_e\). Notably, we may have \(q_E + 1\) elements in \(\mathsf{L}_e\). In Games \(G_2\) and \(G_3\), we transform the experiment to simulate the oracle \(\mathcal{O}^{\mathsf{Dec}_s}(\mathsf{cpk}, \mathsf{ct})\) without knowledge of \(\mathsf{sk}_s^*\). Finally, in Game \(G_4\), we replace \(\mathsf{K}_0^* = \mathsf{H}(\mathsf{cpk}^*, m^*)\) and \(r^* = \mathsf{G}(\mathsf{cpk}^*, m^*)\) with uniformly random values \(\mathsf{K}_0^* \leftarrow_\$ \mathcal{K}\) and \(r^* \leftarrow_\$ \mathcal{R}\). Recall that the event \(\mathsf{QUERY}\) denotes that the adversary queries \(\mathsf{H}(\mathsf{cpk}^*, m^*)\) or \(\mathsf{G}(\mathsf{cpk}^*, m^*)\).

It remains to bound \(\Pr[\mathsf{QUERY} : G_4]\). We construct a reduction \(\mathcal{B}\) against the IND-SCPA security of AFS-PKE as follows. Adversary \(\mathcal{B}\) receives a tuple \((\mathsf{cpk}^*, \mathsf{pk}_s^*, \mathsf{seed}_e^*)\) from its challenger, chooses random messages \(m_0^*, m_1^* \leftarrow_\$ \mathcal{M}\), and submits them to obtain a challenge ciphertext \(\mathsf{ct}_b^*\). It then forwards \((\mathsf{cpk}^*, \mathsf{pk}_s^*, \mathsf{seed}_e^*, \mathsf{ct}_b^*, K^*)\) to \(\mathcal{A}\) and perfectly simulate the game as \(G_4\), where \(K^*\) is sampled uniformly at random. If \(\mathcal{A}\) queries \(\mathsf{H}(\mathsf{cpk}^*, m_{b'}^*)\) or \(\mathsf{G}(\mathsf{cpk}^*, m_{b'}^*)\) in the game, \(\mathcal{B}\) outputs \(b'\) and aborts. Otherwise it outputs a random bit. Since \(m_{1-b}^*\) is information-theoretically hidden, the probability that it is queried is at most \((q_{\mathsf{H}} + q_{\mathsf{G}} + q_{\mathsf{D}})/\lvert\mathcal{M}\rvert\). Assume that this is not the case. Similar to the analysis in IND-LCK-SCCA, we have

\[
\Pr[\mathsf{QUERY} : G_4] \le 2\left(\mathsf{Adv}^{\mathsf{IND\text{-}SCPA}}_{\varPi_{\mathsf{AFS\text{-}PKE}}}(\mathcal{B}) + \frac{q_{\mathsf{H}} + q_{\mathsf{G}} + q_{\mathsf{D}}}{\lvert\mathcal{M}\rvert}\right) .
\]

This completes the proof. \(\square\)

**Security Analysis for IND-ECPA in the ROM.**

*Proof.* Game \(G_0\) is the original IND-ECPA security game, that is,

\[
\mathsf{Adv}^{\mathsf{IND\text{-}ECPA}}_{\varPi_{\mathsf{KEM}}}(\mathcal{A}) = \left\lvert \Pr[G_0^{\mathcal{A}} \Rightarrow 1] - \frac{1}{2} \right\rvert .
\]

**Game** \(G_1\). In Game \(G_1\), we replace \(\mathsf{K}_0^* = \mathsf{H}(\mathsf{cpk}^*, m^*)\) and \(r^* = \mathsf{G}(\mathsf{cpk}^*, m^*)\) with uniformly random values \(\mathsf{K}_0^* \leftarrow_\$ \mathcal{K}\) and \(r^* \leftarrow_\$ \mathcal{R}\). Notably, \(r^*\) is the randomness used to compute the challenge ciphertext \(\mathsf{ct}^*\). Let \(\mathsf{QUERY}\) denote the event that the adversary queries \(\mathsf{H}(\mathsf{cpk}^*, m^*)\) or \(\mathsf{G}(\mathsf{cpk}^*, m^*)\). When \(\mathsf{QUERY}\) does not occur, Games \(G_0\) and \(G_1\) are identical. Therefore,

\[
\left\lvert \Pr[G_0^{\mathcal{A}} \Rightarrow 1] - \Pr[G_1^{\mathcal{A}} \Rightarrow 1] \right\rvert \le \Pr[\mathsf{QUERY} : G_1] .
\]

<!-- PDF page 40 -->

**IND-LCK-SCCA Game** \(G_0\)-\(G_6\)

1: \((\mathsf{pk}_s^*, \mathsf{sk}_s^*) \leftarrow_\$ \mathsf{SKeyGen}'(1^\lambda)\) \
2: \(s^* \leftarrow_\$ \{0,1\}^\lambda,\ \mathsf{L}_e := \emptyset,\ b \leftarrow_\$ \{0,1\},\ \mathsf{cn} \leftarrow 0\) \
3: \(\mathsf{Oracles} = \{\mathcal{O}^{\mathsf{EKeyGen}}, \mathcal{O}^{\mathsf{Dec}_s}, \lvert\mathsf{H}\rangle, \lvert\mathsf{H}_{\mathsf{rej}}\rangle, \lvert\mathsf{G}\rangle\}\) \
4: for \(0 \le i \le q_E - 1\) : \(\qquad\) \(//G_1\)-\(G_6\) \
5: &emsp;\(\mathsf{seed}^i \leftarrow_\$ \{0,1\}^\lambda\) \(\qquad\) \(//G_1\)-\(G_6\) \
6: &emsp;\((\mathsf{pk}_e^i, \mathsf{sk}_e^i) \leftarrow \mathsf{EKeyGen}'(\mathsf{pk}_s^*, \mathsf{seed}^i)\) \(\qquad\) \(//G_1\)-\(G_6\) \
7: &emsp;\(\mathsf{cpk}^i \leftarrow \mathsf{CombPK}'(\mathsf{pk}_s^*, \mathsf{pk}_e^i)\) \(\qquad\) \(//G_1\)-\(G_6\) \
8: &emsp;\(\mathsf{L}_e \leftarrow \mathsf{L}_e \cup \{(\mathsf{cpk}^i, \mathsf{pk}_e^i, \mathsf{sk}_e^i, \mathsf{seed}^i)\}\) \(\qquad\) \(//G_1\)-\(G_6\) \
9: **if** \(\exists\, i \ne j : \mathsf{cpk}^i = \mathsf{cpk}^j\) : **abort** \(\qquad\) \(//G_2\)-\(G_6\) \
10: \(\mathsf{cpk}^* \leftarrow \mathcal{A}^{\mathsf{Oracles}}(\mathsf{pk}_s^*)\) \
11: \(m^* \leftarrow_\$ \mathcal{M}\) \
12: \(\mathsf{K}_0^* \leftarrow \mathsf{H}(\mathsf{cpk}^*, m^*)\) \
13: \(r^* \leftarrow \mathsf{G}(\mathsf{cpk}^*, m^*)\) \
14: \(\mathsf{ct}^* \leftarrow \mathsf{Enc}_{\mathsf{AFS}}(\mathsf{cpk}^*, m^*; r^*)\) \
15: \(\mathsf{K}_1^* \leftarrow_\$ \mathcal{K}\) \
16: \((b', \mathsf{seed}_e') \leftarrow \mathcal{A}^{\mathsf{Oracles}}(\mathsf{pk}_s^*, \mathsf{ct}^*, \mathsf{K}_b^*)\) \
17: \((\mathsf{pk}_e', \mathsf{sk}_e') \leftarrow \mathsf{EKeyGen}_{\mathsf{c}}'(\mathsf{cpk}^*, \mathsf{seed}_e')\) \
18: \(\mathsf{pk}_s' \leftarrow \mathsf{ExtractPK}'(\mathsf{cpk}^*, \mathsf{pk}_e')\) \
19: **if** \(\mathsf{pk}_s' \ne \mathsf{pk}_s^*\) : **abort** \
20: **return** \(b' ? = b\)

\(\mathcal{O}^{\mathsf{EKeyGen}}()\)

1: \(\mathsf{cn} \leftarrow \mathsf{cn} + 1\) \(\qquad\) \(//G_1\)-\(G_6\) \
2: **return** \((\mathsf{cpk}^{\mathsf{cn}}, \mathsf{pk}_e^{\mathsf{cn}}, \mathsf{sk}_e^{\mathsf{cn}}, \mathsf{seed}^{\mathsf{cn}})\) \(\qquad\) \(//G_1\)-\(G_6\) \
3: \(\mathsf{seed} \leftarrow_\$ \{0,1\}^\lambda\) \
4: \((\mathsf{pk}_e, \mathsf{sk}_e) \leftarrow \mathsf{EKeyGen}'(\mathsf{pk}_s^*, \mathsf{seed})\) \
5: \(\mathsf{cpk} \leftarrow \mathsf{CombPK}'(\mathsf{pk}_s^*, \mathsf{pk}_e)\) \
6: \(\mathsf{L}_e \leftarrow \mathsf{L}_e \cup \{(\mathsf{cpk}, \mathsf{pk}_e, \mathsf{sk}_e, \mathsf{seed})\}\) \
7: **return** \((\mathsf{cpk}, \mathsf{pk}_e, \mathsf{sk}_e, \mathsf{seed})\)

\(\mathcal{O}^{\mathsf{Dec}_s}(\mathsf{cpk}, \mathsf{ct})\)

1: **if** \(\mathsf{ct} = \mathsf{ct}^* \wedge \mathsf{cpk} = \mathsf{cpk}^*\) : **return** \(\bot\) \
2: \(V \leftarrow \{(\mathsf{pk}_e', \mathsf{sk}_e', \mathsf{seed}') \mid (\mathsf{cpk}, \mathsf{pk}_e', \mathsf{sk}_e', \mathsf{seed}') \in \mathsf{L}_e\}\) \
3: **if** \(\lvert V\rvert \ne 1\) : **return** \(\bot\) \
4: \((\mathsf{pk}_e', \mathsf{sk}_e', \mathsf{seed}') \leftarrow V\) \
5: \(\tilde{K} \leftarrow \mathsf{H}_{\mathsf{rej}}(\mathsf{cpk}, s^*, \mathsf{ct})\) \(\qquad\) \(//G_0\)-\(G_2\) \
6: \(\tilde{K} \leftarrow \overline{\mathsf{H}}_{\mathsf{rej}}(\mathsf{cpk}, \mathsf{ct})\) \(\qquad\) \(//G_3\)-\(G_6\) \
7: **return** \(\tilde{K}\) \(\qquad\) \(//G_5, G_6\) \
8: \(\mathsf{csk} \leftarrow \mathsf{CombSK}'(\mathsf{sk}_s^*, \mathsf{sk}_e')\) \
9: \(m' \leftarrow \mathsf{Dec}_{\mathsf{AFS}}(\mathsf{csk}, \mathsf{ct})\) \
10: \(K \leftarrow \mathsf{H}(\mathsf{cpk}, m')\) \
11: \(r \leftarrow \mathsf{G}(\mathsf{cpk}, m')\) \
12: **if** \(m' = \bot\) **or** \(\mathsf{Enc}_{\mathsf{AFS}}(\mathsf{cpk}, m'; r) \ne \mathsf{ct}\) : \
13: &emsp;**return** \(\tilde{K}\) \
14: **return** \(K\)

\(\mathsf{H}(\mathsf{cpk}, m)\)

1: **if** \(\exists\, i : \mathsf{cpk} = \mathsf{cpk}^i\) : \(\qquad\) \(//G_5, G_6\) \
2: &emsp;\(\mathsf{ct}' \leftarrow \mathsf{Enc}_{\mathsf{AFS}}(\mathsf{cpk}, m; \mathsf{G}(\mathsf{cpk}, m))\) \(\qquad\) \(//G_5, G_6\) \
3: &emsp;**return** \(\overline{\mathsf{H}}_{\mathsf{rej}}(\mathsf{cpk}, \mathsf{ct}')\) \(\qquad\) \(//G_5, G_6\) \
4: **return** \(\mathsf{H}(\mathsf{cpk}, m)\)

\(\mathsf{G}(\mathsf{cpk}, m)\)

1: **if** \(\exists\, i : \mathsf{cpk} = \mathsf{cpk}^i\) : \(\qquad\) \(//G_2\)-\(G_6\) \
2: **if** \(\exists\, i : \mathsf{cpk} = \mathsf{cpk}^i\) : \(\qquad\) \(//G_2\)-\(G_6\) \
3: &emsp;**return** \(\mathsf{G}_i(m)\) \(\qquad\) \(//G_2, G_3, G_6\) \
4: &emsp;**return** \(\mathsf{G}_i'(m)\) \(\qquad\) \(//G_4, G_5\) \
5: **return** \(\mathsf{G}(\mathsf{cpk}, m)\)

\(\mathsf{H}_{\mathsf{rej}}\)

1: Random Oracles

**Fig. 13.** Games \(G_0\)-\(G_6\) for the proof of IND-LCK-SCCA security in the QROM

In Game \(G_1\), the bit \(b\) is independent of the adversary’s view, and thus

\[
\Pr[G_1^{\mathcal{A}} \Rightarrow 1] = 1/2 .
\]

It remains to bound \(\Pr[\mathsf{QUERY} : G_1]\). We construct a reduction \(\mathcal{B}\) against the IND-ECPA security of AFS-PKE as follows. Adversary \(\mathcal{B}\) receives a tuple \((\mathsf{cpk}^*, \mathsf{pk}_s^*, \mathsf{pk}_e^*, \mathsf{sk}_s^*)\) from its challenger, chooses random messages \(m_0^*, m_1^* \leftarrow_\$ \mathcal{M}\), and submits them to obtain a challenge ciphertext \(\mathsf{ct}_b^*\). It then forwards \((\mathsf{cpk}^*, \mathsf{pk}_s^*, \mathsf{pk}_e^*, \mathsf{sk}_s^*, \mathsf{ct}_b^*, K^*)\) to \(\mathcal{A}\) and perfectly simulates Game \(G_1\), where \(K^*\) is sampled uniformly at random. If \(\mathcal{A}\) queries \(\mathsf{H}(\mathsf{cpk}^*, m_{b'}^*)\) or \(\mathsf{G}(\mathsf{cpk}^*, m_{b'}^*)\), \(\mathcal{B}\) outputs \(b'\) and aborts; otherwise it outputs a random bit. Since \(m_{1-b}^*\) is information-theoretically hidden, the probability that it is queried is at most \((q_{\mathsf{H}} + q_{\mathsf{G}})/\lvert\mathcal{M}\rvert\). Assume that this is not the case. We have

\[
\Pr[\mathsf{QUERY} : G_1] \le 2\left(\mathsf{Adv}^{\mathsf{IND\text{-}ECPA}}_{\varPi_{\mathsf{AFS\text{-}PKE}}}(\mathcal{B}) + \frac{q_{\mathsf{H}} + q_{\mathsf{G}}}{\lvert\mathcal{M}\rvert}\right) .
\]

This completes the proof. \(\square\)

### 6.5 Security Analysis in the Quantum-Accessible Random Oracle Model.

**Security Analysis for IND-LCK-SCCA in the QROM.**

*Proof.* The detailed descriptions of the games are given below, and an overview of Games \(G_0\) to \(G_6\) is provided in Figure 13.

<!-- PDF page 41 -->

**Game \(G_0\).** Game \(G_0\) is the original IND-LCK-SCCA security game. Hence,

\[
\mathsf{Adv}^{\mathsf{IND\text{-}LCK\text{-}SCCA}}_{\mathit{\Pi}_{\mathsf{KEM}}}(\mathcal{A}) = \left\lvert \Pr[G_0^{\mathcal{A}} \Rightarrow 1] - \frac{1}{2} \right\rvert .
\]

**Game \(G_1\).** In this game, we precompute all tuples \((\mathsf{cpk}, \mathsf{pk}_e, \mathsf{sk}_e, \mathsf{seed})\) that will be stored in \(\mathsf{L}_e\). Recall that there are at most \(q_E\) queries to \(\mathcal{O}^{\mathsf{EKeyGen}}()\), we denote the resulting tuples by \((\mathsf{cpk}^i, \mathsf{pk}_e^i, \mathsf{sk}_e^i, \mathsf{seed}^i)\) for \(0 \le i \le q_E - 1\). Moreover, we define \(\mathsf{csk}^i = \mathsf{CombSK}(\mathsf{sk}_s^*, \mathsf{sk}_e^i)\). This change is purely conceptual and does not affect the adversary's view. That is,

\[
\Pr[G_0^{\mathcal{A}} \Rightarrow 1] = \Pr[G_1^{\mathcal{A}} \Rightarrow 1].
\]

**Game \(G_2\).** In this game, we abort if a collision occurs among the precomputed combined public keys, that is, if there exist indices \(i \neq j\) such that \(\mathsf{cpk}^i = \mathsf{cpk}^j\). Conditioned on no abort, each \(\mathsf{cpk}\) corresponds to at most one entry in \(\mathsf{L}_e\), and hence we have \(\lvert V \rvert \le 1\) in \(\mathcal{O}^{\mathsf{Dec}_s}\). By the \(k\)-min-entropy of the combined public key, the collision probability is at most \(q_E^2/2^k\). Moreover, we use an internal random oracle \(\mathsf{G}_i(m)\) to simulate \(\mathsf{G}(\mathsf{cpk}^i, m)\). Games \(G_1\) and \(G_2\) are identical until such a collision occurs; therefore,

\[
\left\lvert \Pr[G_1^{\mathcal{A}} \Rightarrow 1] - \Pr[G_2^{\mathcal{A}} \Rightarrow 1] \right\rvert \le \frac{q_E^2}{2^k} .
\]

**Game \(G_3\).** In this game, we replace \(\mathsf{H}_{\mathsf{rej}}\) inside \(\mathcal{O}^{\mathsf{Dec}_s}\) by a new internal random oracle \(\overline{\mathsf{H}}_{\mathsf{rej}}(\mathsf{cpk}, \mathsf{ct})\) that does not take the secret \(s^*\) as input. Since \(s^* \xleftarrow{\$} \{0,1\}^{\lambda}\) is hidden from \(\mathcal{A}\), Lemma 5.6 implies

\[
\left\lvert \Pr[G_2^{\mathcal{A}} \Rightarrow 1] - \Pr[G_3^{\mathcal{A}} \Rightarrow 1] \right\rvert \le \frac{2 q_{\mathsf{H}_{\mathsf{rej}}}}{\sqrt{2^{\lambda}}} .
\]

**Game \(G_4\).** In this game, for \(0 \le i \le q_E - 1\), we replace the internal random oracle \(\mathsf{G}_i\) by an oracle \(\mathsf{G}'_i\) which samples only "good" randomness for any combined public key \(\mathsf{cpk}^i\), meaning that no decryption failures can occur when using \(\mathsf{Dec}_{\mathsf{AFS}}(\mathsf{csk}^i, \cdot)\) on proper ciphertexts of the form \(\mathsf{Enc}_{\mathsf{AFS}}(\mathsf{cpk}^i, \cdot)\). Specifically, for each \(0 \le i \le q_E - 1\) and \(m \in \mathcal{M}\), we define \(\mathcal{R}^i_{\mathsf{BAD}}(m) = \{r \in \mathcal{R} : \mathsf{Dec}_{\mathsf{AFS}}(\mathsf{csk}^i, \mathsf{Enc}_{\mathsf{AFS}}(\mathsf{cpk}^i, m)) \neq m\}\). In \(G_4\), we replace each internal oracle \(\mathsf{G}_i\), where \(0 \le i \le q_E - 1\), by an oracle \(\mathsf{G}'_i\) that uniformly samples an output in \(\mathcal{R} \setminus \mathcal{R}^i_{\mathsf{BAD}}\). Following the same analysis in the proof of [DHK<sup>+</sup>21, Theorem 3.2, Game 4] and a hybrid argument, we have

\[
\left\lvert \Pr[G_3^{\mathcal{A}} \Rightarrow 1] - \Pr[G_4^{\mathcal{A}} \Rightarrow 1] \right\rvert \le 8 q_E \delta (q_G + q_H + q_D + 1)^2 .
\]

**Game \(G_5\).** In this game, we modify the behavior of \(\mathsf{H}(\mathsf{cpk}, m)\) as follows. For every input such that \(\mathsf{cpk} = \mathsf{cpk}^i\) for some \(0 \le i \le q_E - 1\), we set \(\mathsf{H}(\mathsf{cpk}, m) := \overline{\mathsf{H}}_{\mathsf{rej}}(\mathsf{cpk}^i, \mathsf{ct})\), where \(\mathsf{ct} := \mathsf{Enc}_{\mathsf{AFS}}\big(\mathsf{cpk}^i, m; \mathsf{G}'_i(\mathsf{cpk}^i, m)\big)\). Under this modification of \(\mathsf{H}\), the oracle \(\mathcal{O}^{\mathsf{Dec}_s}\) can be simulated without relying on the secret key \(\mathsf{sk}_s^*\). Concretely, upon any query \(\mathcal{O}^{\mathsf{Dec}_s}(\mathsf{cpk}^i, \mathsf{ct})\) with \(0 \le i \le q_E - 1\), the oracle responds with \(K = \overline{\mathsf{H}}_{\mathsf{rej}}(\mathsf{cpk}^i, \mathsf{ct})\).

Due to the modification introduced in \(G_4\), for every tuple \((\mathsf{cpk}^i, m)\), it holds that if \(\mathsf{Enc}_{\mathsf{AFS}}(\mathsf{cpk}^i, m; \mathsf{G}(\mathsf{cpk}^i, m)) = \mathsf{ct}\), then we have \(\mathsf{Dec}_{\mathsf{AFS}}(\mathsf{csk}^i, \mathsf{ct}) = m\). Consequently, the mapping from \((\mathsf{cpk}^i, m)\) to \((\mathsf{cpk}^i, \mathsf{ct})\) is injective. Moreover, since \(\overline{\mathsf{H}}_{\mathsf{rej}}\) is never evaluated on such inputs in \(G_4\), the adversary's view is identical in Games \(G_4\) and \(G_5\). That is,

\[
\Pr[G_4^{\mathcal{A}} \Rightarrow 1] = \Pr[G_5^{\mathcal{A}} \Rightarrow 1].
\]

**Game \(G_6\).** In this game, we undo the changes in \(G_4\), that is, we replace each \(\mathsf{G}'_i\) by \(\mathsf{G}_i\) for \(0 \le i \le q_E - 1\). Using the same argument as in \(G_4\), we have

\[
\left\lvert \Pr[G_5^{\mathcal{A}} \Rightarrow 1] - \Pr[G_6^{\mathcal{A}} \Rightarrow 1] \right\rvert \le 8 q_E \delta (q_G + q_H + q_D + 1)^2 .
\]

**Game \(G_7\).** In this game, we introduce a single random oracle \(\mathsf{H} \times \mathsf{G} : \mathcal{CPK} \times \mathcal{M} \to \mathcal{K} \times \mathcal{R}\) to jointly simulate the random oracles \(\mathsf{H}\) and \(\mathsf{G}\). That is, we define \((\mathsf{H}(\mathsf{cpk}, m), \mathsf{G}(\mathsf{cpk}, m)) := \mathsf{H} \times \mathsf{G}(\mathsf{cpk}, m)\). Since this change is purely conceptual, we have

\[
\Pr[G_6^{\mathcal{A}} \Rightarrow 1] = \Pr[G_7^{\mathcal{A}} \Rightarrow 1].
\]

<!-- PDF page 42 -->

**Game \(G_8\).** In this game, we replace \(\mathsf{H} \times \mathsf{G}\) with another oracle \(\overline{\mathsf{H} \times \mathsf{G}}\). In particular, \(\overline{\mathsf{H} \times \mathsf{G}}(x) = (K, r)\) if \(x = (\mathsf{cpk}^*, m^*)\), where \(K, r\) are randomly chosen from \(\mathcal{K}, \mathcal{R}\), and \(\overline{\mathsf{H} \times \mathsf{G}}(x) = \mathsf{H} \times \mathsf{G}(x)\) for all \(x \neq (\mathsf{cpk}^*, m^*)\). Notably, \(G_8\) still uses \(\mathsf{H} \times \mathsf{G}(\mathsf{cpk}^*, m^*)\) to compute \(\mathsf{K}_0^*\) and \(r^*\). Therefore in Game \(G_8\), the adversary's view is independent of \(b\), and

\[
\Pr[G_8^{\mathcal{A}} \Rightarrow 1] = 1/2 .
\]

Since we have reprogrammed \(\mathsf{H} \times \mathsf{G}\) in \(G_8\) on \((\mathsf{cpk}^*, m^*)\), by Lemma 5.9 we have

\[
\lvert \Pr[G_7^{\mathcal{A}} \Rightarrow 1] - \Pr[G_8^{\mathcal{A}} \Rightarrow 1] \rvert \le 2 \sqrt{(q_{\mathsf{H}} + q_{\mathsf{G}} + q_{\mathsf{D}} + 1) \Pr[\mathsf{FIND} : \mathcal{C}^{\overline{\mathsf{H} \times \mathsf{G}} \setminus (\mathsf{cpk}^*, m^*)}(m^*)]} .
\]

Here \(\mathcal{C}\) runs Game \(G_8\) with adversary \(\mathcal{A}\) using the oracle \(\overline{\mathsf{H} \times \mathsf{G}} \setminus (\mathsf{cpk}^*, m^*)\) instead of \(\mathsf{H} \times \mathsf{G}\). In particular, \(m^* \xleftarrow{\$} \mathcal{M}\) is treated as an input to \(\mathcal{C}\). Moreover, \(\Pr[\mathsf{FIND} : \mathcal{C}^{\overline{\mathsf{H} \times \mathsf{G}} \setminus (\mathsf{cpk}^*, m^*)}]\) denotes the probability that the oracle \(\mathcal{O}^{SC}_{(\mathsf{cpk}^*, m^*)}\) ever outputs 1 during the execution of \(\mathcal{C}^{\overline{\mathsf{H} \times \mathsf{G}} \setminus (\mathsf{cpk}^*, m^*)}(m^*)\).

**Game \(G_9\).** In this game, we change \(c^* = \mathsf{Enc}_{\mathsf{AFS}}(\mathsf{cpk}^*, m^*; r^*)\) to \(c^* = \mathsf{Enc}_{\mathsf{AFS}}(\mathsf{cpk}^*, \hat{m}^*; r^*)\), where \(\hat{m}^*\) is sampled independently from \(\mathcal{M}\). Let \(\mathcal{D}\) denote the algorithm with no input that runs Game \(G_9\) with adversary \(\mathcal{A}\) and oracle \(\overline{\mathsf{H} \times \mathsf{G}} \setminus (\mathsf{cpk}^*, m^*)\).

To bound \(\left\lvert \Pr[\mathsf{FIND} : \mathcal{C}^{\overline{\mathsf{H} \times \mathsf{G}} \setminus (\mathsf{cpk}^*, m^*)}(m^*)] - \Pr[\mathsf{FIND} : \mathcal{D}^{\overline{\mathsf{H} \times \mathsf{G}} \setminus (\mathsf{cpk}^*, m^*)}()] \right\rvert\), we construct an adversary \(\mathcal{B}\) against the IND-LCK-SCPA security of AFS-PKE as follows. Adversary \(\mathcal{B}\) receives \(\mathsf{pk}_s^*\) from its challenger and forwards it to \(\mathcal{A}\). When \(\mathcal{A}\) outputs \(\mathsf{cpk}^*\), adversary \(\mathcal{B}\) submits it together with two random messages \(m_0^*, m_1^* \xleftarrow{\$} \mathcal{M}\) to its challenger and receives a challenge ciphertext \(\mathsf{ct}_b^*\). Then \(\mathcal{B}\) perfectly simulates Game \(G_9\) for \(\mathcal{A}\), except that it embeds \(\mathsf{ct}^* = \mathsf{ct}_b^*\) and uses \(\overline{\mathsf{H} \times \mathsf{G}} \setminus (\mathsf{cpk}^*, m_0^*)\) to simulate the random oracle instead of \(\mathsf{H} \times \mathsf{G}\). Finally, if \(\mathsf{FIND}\) occurs, \(\mathcal{B}\) outputs 1; otherwise it outputs 0.

It is clear that if \(b = 0\), then \(\mathcal{B}\) provides a perfect simulation of \(\mathcal{C}\), and if \(b = 1\), it provides a perfect simulation of \(\mathcal{D}\). That is, \(\Pr[\mathsf{FIND} : \mathcal{C}^{\overline{\mathsf{H} \times \mathsf{G}} \setminus (\mathsf{cpk}^*, m^*)}(m^*)] = \Pr[\mathcal{B} \Rightarrow 1 : b = 0]\) and \(\Pr[\mathsf{FIND} : \mathcal{D}^{\overline{\mathsf{H} \times \mathsf{G}} \setminus (\mathsf{cpk}^*, m^*)}()] = \Pr[\mathcal{B} \Rightarrow 1 : b = 1]\). Therefore, we have

\[
\left\lvert \Pr[\mathsf{FIND} : \mathcal{C}^{\overline{\mathsf{H} \times \mathsf{G}} \setminus (\mathsf{cpk}^*, m^*)}(m^*)] - \Pr[\mathsf{FIND} : \mathcal{D}^{\overline{\mathsf{H} \times \mathsf{G}} \setminus (\mathsf{cpk}^*, m^*)}()] \right\rvert \le 2\,\mathsf{Adv}^{\mathsf{IND\text{-}LCK\text{-}SCPA}}_{\mathsf{AFS\text{-}PKE}}(\mathcal{B}) .
\]

**Analysis of** \(\Pr[\mathsf{FIND} : \mathcal{D}^{\overline{\mathsf{H} \times \mathsf{G}} \setminus (\mathsf{cpk}^*, m^*)}()]\). There is clear independence between the (empty) input of \(\mathcal{D}\) and the set \(S\). That is, \(m^*\) is independent of the adversary's view. Using Lemma 5.10, we have

\[
\Pr[\mathsf{FIND} : \mathcal{D}^{\overline{\mathsf{H} \times \mathsf{G}} \setminus (\mathsf{cpk}^*, m^*)}()] \le 4(q_{\mathsf{G}} + q_{\mathsf{H}} + q_{\mathsf{D}})/\lvert \mathcal{M} \rvert .
\]

Combining all the bounds completes the proof. \(\square\)

**Security Analysis for IND-SCCA in the QROM.**

*Proof.* Since the proof closely follows the analysis of IND-LCK-SCCA in the QROM, we only highlight the differences here. Game \(G_0\) is the original IND-SCCA security game, i.e.,

\[
\mathsf{Adv}^{\mathsf{IND\text{-}SCCA}}_{\mathit{\Pi}_{\mathsf{AFS\text{-}KEM}}}(\mathcal{A}) = \left\lvert \Pr[G_0^{\mathcal{A}} \Rightarrow 1] - \frac{1}{2} \right\rvert .
\]

Games \(G_1\)--\(G_9\) follow the same sequence of transformations as in the IND-LCK-SCCA proof in the QROM. In particular, in this case we have \(q_E + 1\) elements in \(\mathsf{L}_e\). Thus, we replace the term \(q_E\) in the IND-LCK-SCCA proof with \(q_E + 1\). The final difference from the IND-LCK-SCCA analysis in this proof is the bound \(\Pr[\mathsf{FIND} : \mathcal{C}^{\overline{\mathsf{H} \times \mathsf{G}} \setminus (\mathsf{cpk}^*, m^*)}(m^*)] - \Pr[\mathsf{FIND} : \mathcal{D}^{\overline{\mathsf{H} \times \mathsf{G}} \setminus (\mathsf{cpk}^*, m^*)}()]\).

To bound this term, we construct an adversary \(\mathcal{B}\) against the IND-SCPA security of AFS-PKE as follows. Adversary \(\mathcal{B}\) receives a tuple \((\mathsf{cpk}^*, \mathsf{pk}_s^*, \mathsf{seed}_e^*)\) from its challenger, chooses random messages \(m_0^*, m_1^* \xleftarrow{\$} \mathcal{M}\), and submits them to obtain a challenge ciphertext \(\mathsf{ct}_b^*\). It then forwards \((\mathsf{cpk}^*, \mathsf{pk}_s^*, \mathsf{seed}_e^*, \mathsf{ct}_b^*, K^*)\) to \(\mathcal{A}\) and perfectly simulates the game as in \(G_9\), where \(K^*\) is sampled uniformly at random. Moreover, \(\mathcal{B}\) uses \(\overline{\mathsf{H} \times \mathsf{G}} \setminus (\mathsf{cpk}^*, m_0^*)\) to simulate the random oracle instead of \(\mathsf{H} \times \mathsf{G}\). Finally, if \(\mathsf{FIND}\) occurs, \(\mathcal{B}\) outputs 1; otherwise, it outputs 0.

<!-- PDF page 43 -->

It is clear that if \(b = 0\), then \(\mathcal{B}\) provides a perfect simulation of \(\mathcal{C}\), and if \(b = 1\), it provides a perfect simulation of \(\mathcal{D}\). That is, \(\Pr[\mathsf{FIND} : \mathcal{C}^{\overline{\mathsf{H} \times \mathsf{G}} \setminus (\mathsf{cpk}^*, m^*)}(m^*)] = \Pr[\mathcal{B} \Rightarrow 1 : b = 0]\) and \(\Pr[\mathsf{FIND} : \mathcal{D}^{\overline{\mathsf{H} \times \mathsf{G}} \setminus (\mathsf{cpk}^*, m^*)}()] = \Pr[\mathcal{B} \Rightarrow 1 : b = 1]\). Therefore, we have

\[
\left\lvert \Pr[\mathsf{FIND} : \mathcal{C}^{\overline{\mathsf{H} \times \mathsf{G}} \setminus (\mathsf{cpk}^*, m^*)}(m^*)] - \Pr[\mathsf{FIND} : \mathcal{D}^{\overline{\mathsf{H} \times \mathsf{G}} \setminus (\mathsf{cpk}^*, m^*)}()] \right\rvert \le 2\,\mathsf{Adv}^{\mathsf{IND\text{-}SCPA}}_{\mathsf{AFS\text{-}PKE}} .
\]

This completes the proof. \(\square\)

**Security Analysis for IND-ECPA in the QROM.**

*Proof.* Game \(G_0\) is the original IND-ECPA security game, that is,

\[
\mathsf{Adv}^{\mathsf{IND\text{-}ECPA}}_{\mathit{\Pi}_{\mathsf{KEM}}}(\mathcal{A}) = \left\lvert \Pr[G_0^{\mathcal{A}} \Rightarrow 1] - \frac{1}{2} \right\rvert .
\]

**Game \(G_1\).** In this game, we introduce a single random oracle \(\mathsf{H} \times \mathsf{G} : \mathcal{CPK} \times \mathcal{M} \to \mathcal{K} \times \mathcal{R}\) to jointly simulate the random oracles \(\mathsf{H}\) and \(\mathsf{G}\). That is, we define \((\mathsf{H}(\mathsf{cpk}, m), \mathsf{G}(\mathsf{cpk}, m)) := \mathsf{H} \times \mathsf{G}(\mathsf{cpk}, m)\). The total number of oracle queries made by the adversary to \(\mathsf{H} \times \mathsf{G}\) is at most \(q_{\mathsf{H}} + q_{\mathsf{G}}\). Since this change is purely conceptual, we have

\[
\Pr[G_0^{\mathcal{A}} \Rightarrow 1] = \Pr[G_1^{\mathcal{A}} \Rightarrow 1].
\]

**Game \(G_2\).** In this game, we replace \(\mathsf{H} \times \mathsf{G}\) with another oracle \(\overline{\mathsf{H} \times \mathsf{G}}\). In particular, \(\overline{\mathsf{H} \times \mathsf{G}}(x) = (K, r)\) if \(x = (\mathsf{cpk}^*, m^*)\), where \(K, r\) are sampled uniformly from \(\mathcal{K}, \mathcal{R}\), and \(\overline{\mathsf{H} \times \mathsf{G}}(x) = \mathsf{H} \times \mathsf{G}(x)\) for all \(x \neq (\mathsf{cpk}^*, m^*)\). Notably, Game \(G_2\) still uses \(\mathsf{H} \times \mathsf{G}(\mathsf{cpk}^*, m^*)\) to compute \(\mathsf{K}_0^*\) and \(r^*\). Therefore, in Game \(G_2\), the adversary's view is independent of \(b\), and thus

\[
\Pr[G_2^{\mathcal{A}} \Rightarrow 1] = 1/2 .
\]

Since we have reprogrammed \(\mathsf{H} \times \mathsf{G}\) in \(G_2\) on \((\mathsf{cpk}^*, m^*)\), Lemma 5.9 implies \(\lvert \Pr[G_1^{\mathcal{A}} \Rightarrow 1] - \Pr[G_2^{\mathcal{A}} \Rightarrow 1] \rvert \le 2 \sqrt{(q_{\mathsf{H}} + q_{\mathsf{G}} + q_{\mathsf{D}} + 1) \Pr[\mathsf{FIND} : \mathcal{C}^{\overline{\mathsf{H} \times \mathsf{G}} \setminus (\mathsf{cpk}^*, m^*)}(m^*)]}\). Here \(\mathcal{C}\) runs Game \(G_2\) with adversary \(\mathcal{A}\) using the oracle \(\overline{\mathsf{H} \times \mathsf{G}} \setminus (\mathsf{cpk}^*, m^*)\) instead of \(\mathsf{H} \times \mathsf{G}\). In particular, \(m^* \xleftarrow{\$} \mathcal{M}\) is treated as an input to \(\mathcal{C}\). Moreover, \(\Pr[\mathsf{FIND} : \mathcal{C}^{\overline{\mathsf{H} \times \mathsf{G}} \setminus (\mathsf{cpk}^*, m^*)}]\) denotes the probability that the oracle \(\mathcal{O}^{SC}_{(\mathsf{cpk}^*, m^*)}\) ever outputs 1 during the execution of \(\mathcal{C}^{\overline{\mathsf{H} \times \mathsf{G}} \setminus (\mathsf{cpk}^*, m^*)}(m^*)\).

**Game \(G_3\).** In this game, we change \(c^* = \mathsf{Enc}_{\mathsf{AFS}}(\mathsf{cpk}^*, m^*; r^*)\) to \(c^* = \mathsf{Enc}_{\mathsf{AFS}}(\mathsf{cpk}^*, \hat{m}^*; r^*)\), where \(\hat{m}^*\) is sampled independently from \(\mathcal{M}\). Let \(\mathcal{D}\) denote the algorithm with no input that runs Game \(G_3\) with adversary \(\mathcal{A}\) and oracle \(\overline{\mathsf{H} \times \mathsf{G}} \setminus (\mathsf{cpk}^*, m^*)\).

To bound \(\left\lvert \Pr[\mathsf{FIND} : \mathcal{C}^{\overline{\mathsf{H} \times \mathsf{G}} \setminus (\mathsf{cpk}^*, m^*)}(m^*)] - \Pr[\mathsf{FIND} : \mathcal{D}^{\overline{\mathsf{H} \times \mathsf{G}} \setminus (\mathsf{cpk}^*, m^*)}()] \right\rvert\), we construct a reduction \(\mathcal{B}\) against the IND-ECPA security of AFS-PKE. Adversary \(\mathcal{B}\) receives a tuple \((\mathsf{cpk}^*, \mathsf{pk}_s^*, \mathsf{pk}_e^*, \mathsf{sk}_s^*)\) from its challenger, chooses random messages \(m_0^*, m_1^* \xleftarrow{\$} \mathcal{M}\), and submits them to obtain a challenge ciphertext \(\mathsf{ct}_b^*\). It then forwards \((\mathsf{cpk}^*, \mathsf{pk}_s^*, \mathsf{pk}_e^*, \mathsf{sk}_s^*, \mathsf{ct}_b^*, K^*)\) to \(\mathcal{A}\) and perfectly simulates Game \(G_3\), where \(K^*\) is sampled uniformly at random. Moreover, \(\mathcal{B}\) uses \(\overline{\mathsf{H} \times \mathsf{G}} \setminus (\mathsf{cpk}^*, m_0^*)\) to simulate the random oracle instead of \(\mathsf{H} \times \mathsf{G}\). Finally, if \(\mathsf{FIND}\) occurs, \(\mathcal{B}\) outputs 1; otherwise it outputs 0. It is clear that if \(b = 0\), then \(\mathcal{B}\) provides a perfect simulation of \(\mathcal{C}\), and if \(b = 1\), it provides a perfect simulation of \(\mathcal{D}\). That is, \(\Pr[\mathsf{FIND} : \mathcal{C}^{\overline{\mathsf{H} \times \mathsf{G}} \setminus (\mathsf{cpk}^*, m^*)}(m^*)] = \Pr[\mathcal{B} \Rightarrow 1 : b = 0]\) and \(\Pr[\mathsf{FIND} : \mathcal{D}^{\overline{\mathsf{H} \times \mathsf{G}} \setminus (\mathsf{cpk}^*, m^*)}()] = \Pr[\mathcal{B} \Rightarrow 1 : b = 1]\). Therefore, we have

\[
\left\lvert \Pr[\mathsf{FIND} : \mathcal{C}^{\overline{\mathsf{H} \times \mathsf{G}} \setminus (\mathsf{cpk}^*, m^*)}(m^*)] - \Pr[\mathsf{FIND} : \mathcal{D}^{\overline{\mathsf{H} \times \mathsf{G}} \setminus (\mathsf{cpk}^*, m^*)}()] \right\rvert \le 2\,\mathsf{Adv}^{\mathsf{IND\text{-}ECPA}}_{\mathsf{AFS\text{-}PKE}} .
\]

**Analysis of** \(\Pr[\mathsf{FIND} : \mathcal{D}^{\overline{\mathsf{H} \times \mathsf{G}} \setminus (\mathsf{cpk}^*, m^*)}()]\). There is clear independence between the (empty) input of \(\mathcal{D}\) and the set \(S\), and thus \(m^*\) is independent of the adversary's view. Using Lemma 5.10, we obtain

\[
\Pr[\mathsf{FIND} : \mathcal{D}^{\overline{\mathsf{H} \times \mathsf{G}} \setminus (\mathsf{cpk}^*, m^*)}()] \le 4(q_{\mathsf{G}} + q_{\mathsf{H}})/\lvert \mathcal{M} \rvert .
\]

This completes the proof. \(\square\)

<!-- PDF page 44 -->

## 7 AFS-KEM-BW: AFS-KEM Instantiations from BW-KEM

In this section, we present the construction AFS-KEM-BW derived from BW-KEM [LZS<sup>+</sup>26] under the standard MLWE assumption. The scheme is obtained by applying the \(\mathsf{FO}_{\mathsf{AFS}}\) transformation to the BW-KEM--based instantiation of authenticated forward-secure PKE, denoted AFS-PKE-BW.

In AFS-KEM-BW, we rely on the Module Learning with Errors (MLWE) assumption, as in BW-KEM.

**Definition 7.1 (Module-LWE Problem [LS15]).** Let \(\chi\) be a probability distribution over the ring \(R_q\), and let \(k, l, q\) be positive integers. For an adversary \(\mathcal{A}\), its advantage against the decisional module learning with errors problem \(\mathsf{MLWE}_{\chi,k,l,q}\) is defined as

\[
\mathsf{Adv}_{\mathsf{MLWE}_{\chi,k,l,q}}(\mathcal{A}) := \lvert \Pr[\mathcal{A}(\mathbf{A}, \mathbf{A}\mathbf{s} + \mathbf{e}) = 1] - \Pr[\mathcal{A}(\mathbf{A}, \mathbf{u}) = 1] \rvert \, ,
\]

where \(\mathbf{A} \xleftarrow{\$} \mathcal{R}_q^{k \times l}\), \(\mathbf{s} \xleftarrow{\$} \chi^l\), \(\mathbf{e} \xleftarrow{\$} \chi^k\), and \(\mathbf{u} \xleftarrow{\$} \mathcal{R}_q^k\).

**\(\mathsf{SKeyGen}(1^{\lambda})\)**

1: \(\mathsf{seed}_{\mathsf{pk}} \xleftarrow{\$} \{0,1\}^{\lambda}\) \
2: \(\mathsf{seed}_s \xleftarrow{\$} \{0,1\}^{\lambda}\) \
3: \(\mathbf{A} \leftarrow \mathsf{G}(\mathsf{seed}_{\mathsf{pk}}) \in \mathcal{R}_q^{k \times k}\) \
4: \((\mathbf{s}_s, \mathbf{e}_s) \leftarrow \mathsf{G}'(\mathsf{seed}_s)\) \
&emsp;&emsp;\(\in \mathcal{B}_{\eta_1}^k \times \mathcal{B}_{\eta_1}^k\) \
5: \(\mathbf{t}_s = \mathbf{A}\mathbf{s}_s + \mathbf{e}_s \bmod q\) \
6: \(\mathsf{pk}_s = (\mathsf{seed}_{\mathsf{pk}}, \mathbf{t}_s)\) \
7: \(\mathsf{sk}_s = \mathbf{s}_s\) \
8: **return** \((\mathsf{pk}_s, \mathsf{sk}_s)\)

**\(\mathsf{CombSK}(\mathsf{sk}_s, \mathsf{sk}_e)\)**

1: \(\mathbf{s}_c = \mathsf{sk}_s + \mathsf{sk}_e \bmod q\) \
2: \(\mathsf{csk} = \mathbf{s}_c\) \
3: **return** \(\mathsf{csk}\)

**\(\mathsf{CombPK}(\mathsf{pk}_s, \mathsf{pk}_e)\)**

1: **parse** \((\mathsf{seed}_{\mathsf{pk}}, \mathbf{t}_s) \leftarrow \mathsf{pk}_s\) \
2: **parse** \((\mathsf{seed}_{\mathsf{pk}}, \mathbf{t}_e) \leftarrow \mathsf{pk}_e\) \
3: \(\mathbf{t}_c = \mathbf{t}_s + \mathbf{t}_e \bmod q\) \
4: \(\mathsf{cpk} = (\mathsf{seed}_{\mathsf{pk}}, \mathbf{t}_c)\) \
5: **return** \(\mathsf{cpk}\)

**\(\mathsf{EKeyGen}(\mathsf{pk}_s, \mathsf{seed}_e)\)**

1: **parse** \((\mathsf{seed}_{\mathsf{pk}}, \cdot) \leftarrow \mathsf{pk}_s\) \
2: \(\mathbf{A} \leftarrow \mathsf{G}(\mathsf{seed}_{\mathsf{pk}})\) \
3: \((\mathbf{s}_e, \mathbf{e}_e) \leftarrow \mathsf{G}'(\mathsf{seed}_e)\) \
&emsp;&emsp;\(\in \mathcal{B}_{\eta_1}^k \times \mathcal{B}_{\eta_1}^k\) \
4: \(\mathbf{t}_e = \mathbf{A}\mathbf{s}_e + \mathbf{e}_e \bmod q\) \
5: \(\mathsf{pk}_e = (\mathsf{seed}_{\mathsf{pk}}, \mathbf{t}_e)\) \
6: \(\mathsf{sk}_e = \mathbf{s}_e\) \
7: **return** \((\mathsf{pk}_e, \mathsf{sk}_e)\)

**\(\mathsf{Enc}_{\mathsf{AFS}}(\mathsf{cpk}, m, r)\)**

1: **parse** \((\mathsf{seed}_{\mathsf{pk}}, \mathbf{t}_c) \leftarrow \mathsf{cpk}\) \
2: \(\mathbf{A} \leftarrow \mathsf{G}(\mathsf{seed}_{\mathsf{pk}})\) \
3: \(\mathbf{r} \xleftarrow{\$} \mathcal{B}_{\eta_1}^k\) \
4: \((\mathbf{e}_1, e_2) \xleftarrow{\$} \mathcal{B}_{\eta_2}^k \times \mathcal{B}_{\eta_2}\) \
5: \(\mathbf{u} = \mathbf{A}^T \mathbf{r} + \mathbf{e}_1\) \
6: \(v = \mathbf{t}_c^T \mathbf{r} + e_2 + \mathsf{Encode}(m)\) \
7: \(\mathsf{ct}_1 = \mathsf{Compress}_q(\mathbf{u}, d_u)\) \
8: \(\mathsf{ct}_2 = \mathsf{Compress}_q(v, d_v)\) \
9: **return** \(\mathsf{ct} = (\mathsf{ct}_1, \mathsf{ct}_2)\)

**\(\mathsf{EKeyGen}_{\mathsf{c}}(\mathsf{cpk}, \mathsf{seed}_e)\)**

1: **parse** \((\mathsf{seed}_{\mathsf{pk}}, \cdot) \leftarrow \mathsf{cpk}\) \
2: \(\mathbf{A} \leftarrow \mathsf{G}(\mathsf{seed}_{\mathsf{pk}})\) \
3: \((\mathbf{s}_e, \mathbf{e}_e) \leftarrow \mathsf{G}'(\mathsf{seed}_e)\) \
&emsp;&emsp;\(\in \mathcal{B}_{\eta_1}^k \times \mathcal{B}_{\eta_1}^k\) \
4: \(\mathbf{t}_e = \mathbf{A}\mathbf{s}_e + \mathbf{e}_e \bmod q\) \
5: \(\mathsf{pk}_e = (\mathsf{seed}_{\mathsf{pk}}, \mathbf{t}_e)\) \
6: \(\mathsf{sk}_e = \mathbf{s}_e\) \
7: **return** \((\mathsf{pk}_e, \mathsf{sk}_e)\)

**\(\mathsf{Dec}_{\mathsf{AFS}}(\mathsf{csk}, \mathsf{ct})\)**

1: \(\mathbf{u}' = \mathsf{Decompress}_q(\mathsf{ct}_1, d_u)\) \
2: \(v' = \mathsf{Decompress}_q(\mathsf{ct}_2, d_v)\) \
3: \(m' = \mathsf{Decode}(v' - \mathbf{s}_c^T \mathbf{u}')\) \
4: **return** \(m'\)

**\(\mathsf{ExtractPK}(\mathsf{cpk}, \mathsf{pk}_e)\)**

1: **parse** \((\mathsf{seed}_{\mathsf{pk}}, \mathbf{t}_c) \leftarrow \mathsf{cpk}\) \
2: **parse** \((\mathsf{seed}_{\mathsf{pk}}, \mathbf{t}_e) \leftarrow \mathsf{pk}_e\) \
3: \(\mathbf{t}_s = \mathbf{t}_c - \mathbf{t}_e \bmod q\) \
4: \(\mathsf{pk}_s = (\mathsf{seed}_{\mathsf{pk}}, \mathbf{t}_s)\) \
5: **return** \(\mathsf{pk}_s\)

**Fig. 14.** Algorithms for AFS-PKE-BW.

### 7.1 AFS-PKE-BW

We use the notation introduced in Section 2.1. In particular, \(k\) denotes the module rank, \(\lambda\) denotes the bit length of seeds and key strings, and the message space is \(\mathcal{M} = \{0,1\}^{\frac{N}{n}\mu_0}\), where \(\mu_0\) is defined as in Section 2.1.

Let \(\mathsf{G} : \{0,1\}^* \to \mathcal{R}_q^*\) and \(\mathsf{G}' : \{0,1\}^* \to \mathcal{B}_\eta^*\) be extendable-output functions (XOFs) that take bit strings as input and produce outputs of the required lengths and dimensions. In particular, \(\mathsf{G}\) is used to derive public matrices over \(\mathcal{R}_q\), while \(\mathsf{G}'\) is used to derive short secret and error vectors over the centered binomial distribution. Fig. 14 illustrates the construction of AFS-PKE-BW, derived from the PKE component of BW-KEM.

<!-- PDF page 45 -->

We define \(\mathsf{Compress}_q(x, d) = \lfloor 2^d x / q \rceil \bmod {}^{+}2^d\) and \(\mathsf{Decompress}_q(x, d) = \lfloor q x / 2^d \rceil\) for \(x \in \mathbb{Z}_q\), and apply these functions coefficient-wise to elements of \(\mathcal{R}_q\). Moreover, \(\mathsf{Encode}(\cdot)\) and \(\mathsf{Decode}(\cdot)\) rely on the scalable nested-lattice coding technique described in the BW-KEM proposal; see Fig. 2.

In BW-KEM.PKE, a public key consists of a polynomial vector and a seed, namely \(\mathsf{pk} = (\mathbf{t}, \rho)\) with \(\mathbf{t} \in \mathcal{R}_q^k\). Accordingly, key combination reuses the seed and performs coefficient-wise addition modulo \(q\) on the polynomial vectors. Formally, for a static public key \(\mathsf{pk}_s = (\mathbf{t}_s, \rho)\) and an ephemeral public key \(\mathsf{pk}_e = (\mathbf{t}_e, \rho)\) generated with respect to the same seed \(\rho\), the composite public key is defined as \(\mathsf{cpk} = (\mathbf{t}_s + \mathbf{t}_e \bmod q, \rho)\), and the composite secret key is defined as \(\mathsf{csk} = \mathsf{sk}_s + \mathsf{sk}_e \bmod q\). The original static public key can be efficiently recovered by subtracting the ephemeral public key from the composite public key, yielding an algebraic ExtractPK procedure with perfect correctness. This construction critically relies on the additive homomorphism of the underlying MLWE public keys. The detailed description of AFS-PKE-BW is given in Fig. 14.

**Theorem 7.2 (Correctness of AFS-PKE-BW).** Let \(\mathbf{s}_s, \mathbf{e}_s, \mathbf{s}_e, \mathbf{e}_e, \mathbf{r}, \mathbf{e}_1\), and \(e_2\) be random variables distributed as specified in Fig. 14. Let \(\boldsymbol{\epsilon}_{\mathbf{u}} \leftarrow \phi_{d_{\mathbf{u}}}^{k}\) and \(\epsilon_v \leftarrow \phi_{d_v}\), where the distribution \(\phi_d^m\) over \(\mathcal{R}_q^m\) is defined as follows: sample \(\mathbf{x} \xleftarrow{\$} \mathcal{R}_q^m\) and output \(\big(\mathbf{x} - \mathsf{Decompress}_q(\mathsf{Compress}_q(\mathbf{x}, d), d)\big) \bmod {}^{\pm}q\). For a polynomial \(f\), let \(D = N/n\) and define its \(i\)-th block as \((f)_i = (f_i, f_{i+D}, f_{i+2D}, \ldots, f_{i+(n-1)D})\) for \(i \in \{0, 1, \ldots, D-1\}\). That is, each block contains \(n\) coefficients spaced exactly \(D = N/n\) positions apart. Let \(\mathsf{Err}\) be the error polynomial \((\mathbf{e}_s + \mathbf{e}_e)^T \mathbf{r} - (\mathbf{s}_s + \mathbf{s}_e)^T (\mathbf{e}_1 + \boldsymbol{\epsilon}_{\mathbf{u}}) + e_2 + \epsilon_v\). Define

\[
\delta = 1 - \Pr\left[ \lVert (\mathsf{Err})_i \rVert_{q,2} < r_0, \ \forall i \in \{0, 1, \ldots, D-1\} \right] ,
\]

where \(r_0 = \frac{q\sqrt{2n}}{2^{\tau+2}} - \frac{\sqrt{n}}{2}\left( \frac{q}{\hat{q}} + 1 \right)\). Then AFS-PKE-BW is \(\delta\)-correct.

*Proof.* From Algorithm \(\mathsf{Dec}_{\mathsf{AFS}}(\mathsf{csk}, \mathsf{ct})\), the value of \(\mathbf{u}'\) is given by

\[
\begin{aligned}
\mathbf{u}' &= \mathsf{Decompress}_{2^{d_{\mathbf{u}}}, q}\big(\mathsf{Compress}_{q, 2^{d_{\mathbf{u}}}}(\mathbf{A}^T \mathbf{r} + \mathbf{e}_1)\big) \\
&= \mathbf{A}^T \mathbf{r} + \mathbf{e}_1 + \boldsymbol{\epsilon}_{\mathbf{u}},
\end{aligned}
\]

for some \(\boldsymbol{\epsilon}_{\mathbf{u}} \in \mathcal{R}_q^k\). Similarly, the value of \(v'\) is computed as

\[
\begin{aligned}
v' &= \mathsf{Decompress}_{2^{d_v}, q}\big(\mathsf{Compress}_{q, 2^{d_v}}(\mathbf{t}_c^T \mathbf{r} + e_2 + \lfloor \mathsf{PolyEncode}(m) \rceil)\big) \\
&= (\mathbf{A}\mathbf{s}_c + \mathbf{e}_c)^T \mathbf{r} + e_2 + \lfloor \mathsf{PolyEncode}(m) \rceil + \epsilon_v,
\end{aligned}
\]

for some \(\epsilon_v \in \mathcal{R}_q\). We may safely assume that \(\boldsymbol{\epsilon}_{\mathbf{u}}\) and \(\epsilon_v\) follow the distributions \(\phi_{d_{\mathbf{u}}}^k\) and \(\phi_{d_v}\), respectively, since they both take the form

\[
\big(\mathbf{x} - \mathsf{Decompress}_{2^d, q}(\mathsf{Compress}_{q, 2^d}(\mathbf{x}))\big) \bmod {}^{\pm}q,
\]

where \(\mathbf{x}\) is pseudorandom under the hardness assumption of the Module-LWE problem.

Denote \(\epsilon_1 = \left\lfloor \frac{\hat{q}}{q}(v' - \mathbf{s}_c^T \mathbf{u}') \right\rceil - \frac{\hat{q}}{q}(v' - \mathbf{s}_c^T \mathbf{u}')\), and \(\epsilon_2 = \lfloor \mathsf{PolyEncode}(m) \rceil - \mathsf{PolyEncode}(m)\). Then, it follows that

\[
m' = \mathsf{PolyDecode}_{\mathcal{C}_{n,\tau}\left(\frac{q}{2^\tau}\right)} \left( \frac{q}{\hat{q}} \left\lfloor \frac{\hat{q}}{q} \left( v' - \mathbf{s}_c^T \mathbf{u}' \right) \right\rceil \bmod {}^{\pm}q \right) .
\]

We then derive

\[
\begin{aligned}
\frac{q}{\hat{q}} \left\lfloor \frac{\hat{q}}{q}(v' - \mathbf{s}_c^T \mathbf{u}') \right\rceil &= v' - \mathbf{s}_c^T \mathbf{u}' + \frac{q}{\hat{q}} \epsilon_1 \\
&= (\mathbf{A}\mathbf{s}_c + \mathbf{e}_c)^T \mathbf{r} + e_2 + \lfloor \mathsf{PolyEncode}(m) \rceil + \epsilon_v - \mathbf{s}_c^T (\mathbf{A}^T \mathbf{r} + \mathbf{e}_1 + \boldsymbol{\epsilon}_{\mathbf{u}}) + \frac{q}{\hat{q}} \epsilon_1 \\
&= \mathsf{PolyEncode}(m) + \mathbf{e}_c^T \mathbf{r} - \mathbf{s}_c^T (\mathbf{e}_1 + \boldsymbol{\epsilon}_{\mathbf{u}}) + e_2 + \epsilon_v + \frac{q}{\hat{q}} \epsilon_1 + \epsilon_2 .
\end{aligned}
\]

<!-- PDF page 46 -->

Every \(n\) coefficients spaced \(D = \frac{N}{n}\) positions apart of \(\mathsf{PolyEncode}(m)\) (referred to as a *block*) essentially correspond to a lattice code vector in \(\mathcal{C}_{n,\tau}(\frac{q}{2^\tau})\). The deviation from the target lattice point is then bounded by

\[
\begin{aligned}
& \left\lVert (\mathbf{e}_c^T \mathbf{r} - \mathbf{s}_c^T (\mathbf{e}_1 + \boldsymbol{\epsilon}_{\mathbf{u}}) + e_2 + \epsilon_v)_i \right\rVert_{q,2} + \frac{q}{\hat{q}} \lVert (\epsilon_1)_i \rVert_{q,2} + \lVert (\epsilon_2)_i \rVert_{q,2} \\
\le{} & \left\lVert (\mathbf{e}_c^T \mathbf{r} - \mathbf{s}_c^T (\mathbf{e}_1 + \boldsymbol{\epsilon}_{\mathbf{u}}) + e_2 + \epsilon_v)_i \right\rVert_{q,2} + \frac{\sqrt{n}}{2} \left( \frac{q}{\hat{q}} + 1 \right) ,
\end{aligned}
\]

since \((\epsilon_1)_i, (\epsilon_2)_i \in (-\frac{1}{2}, \frac{1}{2}]^n\).

According to the decoding theorem in our BW-KEM proposal, decoding succeeds whenever the above deviation is smaller than the packing radius \(\frac{q\sqrt{2n}}{2^{\tau+2}}\). Hence, the decryption error probability of AFS-PKE-BW is

\[
1 - \Pr\left[ \left\lVert ((\mathbf{e}_s + \mathbf{e}_e)^T \mathbf{r} - (\mathbf{s}_s + \mathbf{s}_e)^T (\mathbf{e}_1 + \boldsymbol{\epsilon}_{\mathbf{u}}) + e_2 + \epsilon_v)_i \right\rVert_{q,2} < r_0, \ \forall i \right] ,
\]

where \(r_0 = \frac{q\sqrt{2n}}{2^{\tau+2}} - \frac{\sqrt{n}}{2}(\frac{q}{\hat{q}} + 1)\). \(\square\)

**Theorem 7.3 (IND-LCK-SCPA Security of AFS-PKE-BW in the ROM/QROM).** We model the hash functions \(\mathsf{G}\) and \(\mathsf{G}'\) as random oracles. For any adversary \(\mathcal{A}\) against the IND-LCK-SCPA security of AFS-PKE-BW making at most \(q_{\mathsf{G}}\) and \(q_{\mathsf{G}'}\) queries to \(\mathsf{G}\) and \(\mathsf{G}'\), respectively, there exist adversaries \(\mathcal{B}\) and \(\mathcal{C}\) running in time comparable to that of \(\mathcal{A}\) such that

\[
\mathsf{Adv}^{\mathsf{IND\text{-}LCK\text{-}SCPA}}_{\mathsf{AFS\text{-}PKE\text{-}BW}}(\mathcal{A}) \le \mathsf{Adv}^{\mathsf{MLWE}}_{\mathcal{B}_{\eta_1},k,k,q}(\mathcal{B}) + q_{\mathsf{G}'} \mathsf{Adv}^{\mathsf{MLWE}}_{\mathcal{B}_{\eta_1},k+1,k,q}(\mathcal{C}) + q_{\mathsf{G}'} \, 2^{-\lambda} .
\]

If the hash functions \(\mathsf{G}\) and \(\mathsf{G}'\) are modeled as quantum-accessible random oracles and \(\mathcal{A}\) makes at most \(q_{\mathsf{G}}\) and \(q_{\mathsf{G}'}\) quantum queries to \(\mathsf{G}\) and \(\mathsf{G}'\), respectively, then there exist adversaries \(\mathcal{B}\) and \(\mathcal{C}\) running in time comparable to that of \(\mathcal{A}\) such that

\[
\mathsf{Adv}^{\mathsf{IND\text{-}LCK\text{-}SCPA}}_{\mathsf{AFS\text{-}PKE\text{-}BW}}(\mathcal{A}) \le \mathsf{Adv}^{\mathsf{MLWE}}_{\mathcal{B}_{\eta_1},k,k,q}(\mathcal{B}) + (2q_{\mathsf{G}'} + 1)^2 \, \mathsf{Adv}^{\mathsf{MLWE}}_{\mathcal{B}_{\eta_1},k+1,k,q}(\mathcal{C}) + 2q_{\mathsf{G}'} \, 2^{-\lambda/2} .
\]

*Proof sketch.* We outline the ROM proof of IND-LCK-SCPA security. We first assume that the adversary queries \(\mathsf{G}'(\mathsf{seed}'_e)\) before outputting \(\mathsf{seed}'_e\). The proof invokes the MLWE assumption to replace the static public key \(\mathsf{pk}_s^*\) with a uniformly random element. Conditioned on not aborting, the adversary's output \(\mathsf{cpk}^*\) and \(\mathsf{seed}'_e\) must satisfy \(\mathsf{cpk}^* = (\mathbf{t}_s^* + \mathbf{A}\mathbf{s}_e^* + \mathbf{e}_e^*, \rho^*)\), where \((\mathbf{s}_e^*, \mathbf{e}_e^*) = \mathsf{G}'(\mathsf{seed}'_e)\) and \(\mathbf{A}\) is generated from \(\rho^*\). In the next game hop, the challenger guesses the index of the random-oracle query on \(\mathsf{seed}'_e\) among the at most \(q_{\mathsf{G}'}\) queries to \(\mathsf{G}'\). This guess succeeds with probability at least \(1/q_{\mathsf{G}'}\). Upon a correct guess, the challenger samples \((\mathbf{s}_e^*, \mathbf{e}_e^*)\) in advance and embeds this value into the random oracle at the guessed query. It then samples \(\mathbf{t}_c^*\) uniformly, sets \(\mathbf{t}_s^* := \mathbf{t}_c^* - (\mathbf{A}\mathbf{s}_e^* + \mathbf{e}_e^*)\), and uses \(\mathsf{cpk}^* = (\mathbf{t}_c^*, \rho^*)\) to compute the challenge ciphertext \(\mathsf{ct}^*\). Since \(\mathbf{t}_c^*\) is uniformly random, the MLWE assumption allows us to replace the ciphertext component \((\mathbf{u}, v)\) in \(\mathsf{ct}^*\) with uniformly random values. In the QROM, the guessing step is justified via the measure-and-reprogram technique [DFMS19, DFM20].

**Security Analysis in the ROM.**

*Proof.* We proceed with a sequence of games, where \(G_3\) and \(G_4\) are given in detail in Fig. 15.

**Game \(G_0\).** Game \(G_0\) is the initial IND-LCK-SCPA security game. Moreover, we assume that the adversary queries \(\mathsf{G}'(\mathsf{seed}'_e)\) before outputting \(\mathsf{seed}'_e\). Notably, this does not change the adversary's advantage. Indeed, for any adversary \(\mathcal{A}\) making at most \(q_{\mathsf{G}'}\) queries to \(\mathsf{G}'\), we can construct a random oracle middleman adversary \(\mathcal{A}'\) that always queries \(\mathsf{G}'(\mathsf{seed}'_e)\) before outputting the value \(\mathsf{seed}'_e\) received from \(\mathcal{A}\). Moreover, the combined public key \(\mathsf{cpk}^*\) output by the adversary must be well-formed, namely \(\mathsf{cpk}^* = (\mathsf{seed}^*_{\mathsf{pk}}, \mathbf{t}_c^*)\), where \(\mathsf{seed}^*_{\mathsf{pk}}\) is the seed in \(\mathsf{pk}_s^*\) used to generate the matrix \(\mathbf{A}\). Otherwise, the game aborts, since this would imply \(\mathsf{pk}'_s \neq \mathsf{pk}_s^*\). That is,

\[
\mathsf{Adv}^{\mathsf{IND\text{-}LCK\text{-}SCPA}}_{\mathsf{AFS\text{-}PKE\text{-}BW}}(\mathcal{A}) = \mathsf{Adv}^{G_0}(\mathcal{A}).
\]

<!-- PDF page 47 -->

**IND-LCK-SCPA Game \(G_3\)**

1: \(\mathbf{A} \xleftarrow{\$} \mathcal{R}_q^{k \times k}\) \
2: \(\mathsf{pk}_s^* = (\mathsf{seed}_{\mathsf{pk}}^*, \mathbf{t}_s^*) \xleftarrow{\$} \{0,1\}^{256} \times \mathcal{R}_q^k\) \
3: \((\mathsf{cpk}^*, m_0, m_1) \leftarrow \mathcal{A}^{\mathsf{G},\mathsf{G}'}(\mathsf{pk}_s^*)\) \
4: \(b \xleftarrow{\$} \{0,1\}\) \
5: \(\mathsf{ct}^* \xleftarrow{\$} \mathsf{Enc}_{\mathsf{AFS}}(\mathsf{cpk}^*, m_b)\) \
6: \((b', \mathsf{seed}'_e) \leftarrow \mathcal{A}^{\mathsf{G},\mathsf{G}'}(\mathsf{pk}_s^*, \mathsf{ct}^*)\) \
7: **parse** \((\mathsf{seed}_{\mathsf{pk}}^*, \mathbf{t}_c^*) \leftarrow \mathsf{cpk}^*\) \
8: \((\mathbf{s}'_e, \mathbf{e}'_e) \leftarrow \mathsf{G}'(\mathsf{seed}'_e)\) \
9: \(\mathbf{t}'_e = \mathbf{A}\mathbf{s}'_e + \mathbf{e}'_e\) \
10: \(\mathbf{t}'_s = \mathbf{t}_c^* - \mathbf{t}'_e\) \
11: **if** \(\mathbf{t}'_s \neq \mathbf{t}_s^*\) : **abort** \
12: **return** \(b' ? = b\)

**IND-LCK-SCPA Game \(G_4\)**

1: \((\mathsf{seed}_{\mathsf{pk}}^*, \mathbf{A}) \xleftarrow{\$} \{0,1\}^{256} \times \mathcal{R}_q^{k \times k}\) \
2: \((\mathbf{s}_e^*, \mathbf{e}_e^*) \xleftarrow{\$} \mathcal{B}_{\eta_1}^k \times \mathcal{B}_{\eta_1}^k\) \
3: \(\mathbf{t}_e^* = \mathbf{A}\mathbf{s}_e^* + \mathbf{e}_e^*\) \
4: \(\mathbf{t}_c^* \xleftarrow{\$} \mathcal{R}_q^k\) \
5: \(\mathsf{cpk}^* = (\mathsf{seed}_{\mathsf{pk}}^*, \mathbf{t}_c^*)\) \
6: \(\mathsf{pk}_s^* = (\mathsf{seed}_{\mathsf{pk}}^*, \mathbf{t}_c^* - \mathbf{t}_e^*)\) \
7: \(\mathsf{cn} = -1\) \
8: \(i \xleftarrow{\$} [q_{\mathsf{G}'}]\) \
9: \((m_0, m_1) \leftarrow \mathcal{A}^{\mathsf{G},\mathsf{G}'}(\mathsf{pk}_s^*)\) \
10: \(b \xleftarrow{\$} \{0,1\}\) \
11: \(\mathsf{ct}^* \xleftarrow{\$} \mathsf{Enc}_{\mathsf{AFS}}(\mathsf{cpk}^*, m_b)\) \
12: \(b' \leftarrow \mathcal{A}^{\mathsf{G},\mathsf{G}'}(\mathsf{pk}_s^*, \mathsf{ct}^*)\) \
13: **return** \(b' ? = b\)

**\(\mathsf{G}'(\mathsf{seed})\)**

1: **if** \(\exists \mathbf{s}, \mathbf{e} : (\mathsf{seed}, \mathbf{s}, \mathbf{e}) \in \mathsf{L}_{\mathsf{G}'}\) : \
2: &emsp;&emsp;**return** \((\mathbf{s}, \mathbf{e})\) \
3: \((\mathbf{s}, \mathbf{e}) \xleftarrow{\$} \mathcal{B}_{\eta_1}^k \times \mathcal{B}_{\eta_1}^k\) \
4: \(\mathsf{cn} \leftarrow \mathsf{cn} + 1\) &emsp;&emsp; //\(G_4\) \
5: **if** \(\mathsf{cn} = i : (\mathbf{s}, \mathbf{e}) \leftarrow (\mathbf{s}_e^*, \mathbf{e}_e^*)\) &emsp;&emsp; //\(G_4\) \
6: \(\mathsf{L}_{\mathsf{G}'} \leftarrow \mathsf{L}_{\mathsf{G}'} \cup \{(\mathsf{seed}, \mathbf{s}, \mathbf{e})\}\) \
7: **return** \((\mathbf{s}, \mathbf{e})\)

**\(\mathsf{G}(\mathsf{seed}_{\mathsf{pk}})\)**

1: **if** \(\mathsf{seed}_{\mathsf{pk}} = \mathsf{seed}_{\mathsf{pk}}^*\) : **return** \(\mathbf{A}\) \
2: **if** \(\exists \mathbf{A}' : (\mathsf{seed}_{\mathsf{pk}}, \mathbf{A}') \in \mathsf{L}_{\mathsf{G}}\) : \
3: &emsp;&emsp;**return** \(\mathbf{A}'\) \
4: \(\mathbf{A}' \xleftarrow{\$} \mathcal{R}_q^{k \times k}\) \
5: \(\mathsf{L}_{\mathsf{G}} \leftarrow \mathsf{L}_{\mathsf{G}} \cup \{(\mathsf{seed}_{\mathsf{pk}}, \mathbf{A}')\}\) \
6: **return** \(\mathbf{A}'\)

**Fig. 15.** Games \(G_3\), \(G_4\) for the IND-LCK-SCPA security of AFS-PKE-BW in the ROM

**Game \(G_1\).** In game \(G_1\), we change how to simulate the random oracle \(\mathsf{G}\). Specifically, at the beginning of the game, we first sample \((\mathsf{seed}_{\mathsf{pk}}^*, \mathbf{A}) \xleftarrow{\$} \{0,1\}^{256} \times \mathcal{R}_q^{k \times k}\). Then we define \(\mathsf{G}\) such that \(\mathsf{G}(\mathsf{seed}_{\mathsf{pk}}^*) = \mathbf{A}\). This game is the same as \(G_0\) for \(\mathcal{A}\), thus

\[
\mathsf{Adv}^{G_0}(\mathcal{A}) = \mathsf{Adv}^{G_1}(\mathcal{A}).
\]

**Game \(G_2\).** In this game, we replace \((\mathbf{s}_s^*, \mathbf{e}_s^*) \leftarrow \mathsf{G}'(\mathsf{seed}_s^*)\) with uniformly random \((\mathbf{s}_s^*, \mathbf{e}_s^*) \xleftarrow{\$} \mathcal{B}_{\eta_1}^k \times \mathcal{B}_{\eta_1}^k\). If the adversary never queries \(\mathsf{G}'(\mathsf{seed}_s^*)\), then Games \(G_1\) and \(G_2\) are identical for the adversary. Since \(\mathsf{seed}_s^* \xleftarrow{\$} \{0,1\}^{\lambda}\) is uniformly random from the adversary's perspective, the probability that the adversary queries it is at most \(q_{\mathsf{G}'}/2^{\lambda}\). Therefore, we have

\[
\left\lvert \mathsf{Adv}^{G_1}(\mathcal{A}) - \mathsf{Adv}^{G_2}(\mathcal{A}) \right\rvert \le \frac{q_{\mathsf{G}'}}{2^{\lambda}} .
\]

**Game \(G_3\).** In game \(G_3\), \(\mathbf{t}_s^* = \mathbf{A}\mathbf{s}_s^* + \mathbf{e}_s^*\) is sampled uniformly at random. For any adversary that can distinguish between \(G_2\) and \(G_3\), there exists an adversary \(\mathcal{B}\) that can solve the \(\mathsf{MLWE}(\mathcal{B}_{\eta_1}, k, k, q)\) problem. Therefore, we have

\[
\left\lvert \mathsf{Adv}^{G_2}(\mathcal{A}) - \mathsf{Adv}^{G_3}(\mathcal{A}) \right\rvert \le \mathsf{Adv}^{\mathsf{MLWE}}_{\mathcal{B}_{\eta_1},k,k,q}(\mathcal{B}).
\]

**Game \(G_4\).** The full description of \(G_4\) is given in Fig. 15. In particular, in \(G_4\) the challenger samples a uniformly random \(\mathbf{t}_c^* \xleftarrow{\$} \mathcal{R}_q^k\) and defines the challenge composite public key as \(\mathsf{cpk}^* = (\mathsf{seed}_{\mathsf{pk}}^*, \mathbf{t}_c^*)\), which is used to compute \(\mathsf{ct}^*\). It further samples independent ephemeral secrets \((\mathbf{s}_e^*, \mathbf{e}_e^*)\) and an index \(i \xleftarrow{\$} [q_{\mathsf{G}'}]\), and sets \(\mathbf{t}_e^* := \mathbf{A}\mathbf{s}_e^* + \mathbf{e}_e^*\) and \(\mathsf{pk}_s^* = (\mathsf{seed}_{\mathsf{pk}}^*, \mathbf{t}_c^* - \mathbf{t}_e^*)\). When the adversary makes the \((i+1)\)-th query to \(\mathsf{G}'\), the challenger returns \((\mathbf{s}_e^*, \mathbf{e}_e^*)\).

<!-- PDF page 48 -->

For any adversary \(\mathcal{A}\) that wins in Game \(G_3\), we construct an adversary \(\hat{\mathcal{A}}\) attacking the Game \(G_4\) as follows. The adversary \(\hat{\mathcal{A}}\) forwards \(\mathsf{pk}_s^*\) to \(\mathcal{A}\). Upon receiving \((\mathsf{cpk}', m_0, m_1)\) from \(\mathcal{A}\), it forwards \((m_0, m_1)\) to its challenger and obtains the challenge ciphertext \(\mathsf{ct}^*\), which is then given to \(\mathcal{A}\). All random-oracle queries of \(\mathcal{A}\) are answered using \(\hat{\mathcal{A}}\)'s own oracle access. Finally, when \(\mathcal{A}\) outputs \((b', \mathsf{seed}'_e)\), \(\hat{\mathcal{A}}\) outputs the bit \(b'\). In particular, when the sampled index \(i \xleftarrow{\$} [q_{\mathsf{G}'}]\) in \(G_4\) coincides with the first query of the form \(\mathsf{G}'(\mathsf{seed}'_e)\) made by \(\mathcal{A}\) (which occurs with probability \(1/q_{\mathsf{G}'}\)), the composite public key \(\mathsf{cpk}\) output by \(\mathcal{A}\) is identical to the challenge value \(\mathsf{cpk}^*\) in the game of \(\hat{\mathcal{A}}\), provided that the game of \(\mathcal{A}\) does not abort. Therefore, the simulation for \(\mathcal{A}\) is perfect, and \(\hat{\mathcal{A}}\) succeeds whenever \(\mathcal{A}\) succeeds. Consequently, we have

\[
\mathsf{Adv}^{G_3}(\mathcal{A}) \le q_{\mathsf{G}'} \cdot \mathsf{Adv}^{G_4}(\hat{\mathcal{A}}).
\]

**Game \(G_5\).** In Game \(G_5\), the values \(\mathbf{u} = \mathbf{A}^T \mathbf{r} + \mathbf{e}_1\) and \(v = \mathbf{t}_c^{*T} \mathbf{r} + e_2\) in the challenge ciphertext \(\mathsf{ct}^*\) are replaced by uniformly random values \(\mathbf{u} \xleftarrow{\$} \mathcal{R}_q^k\) and \(v \xleftarrow{\$} \mathcal{R}_q\). Note that adding any fixed value \(\lfloor \frac{q}{2} \rceil m\) to \(v\) preserves the uniform distribution over \(\mathcal{R}_q\). For any adversary that can distinguish Game \(G_4\) from Game \(G_5\), we can construct an adversary \(\mathcal{C}\) against \(\mathsf{MLWE}(\mathcal{B}_{\eta_1}, k+1, k, q)\) such that

\[
\left\lvert \mathsf{Adv}^{G_4}(\mathcal{A}) - \mathsf{Adv}^{G_5}(\mathcal{A}) \right\rvert \le \mathsf{Adv}^{\mathsf{MLWE}}_{\mathcal{B}_{\eta_1},k+1,k,q}(\mathcal{C}).
\]

In game \(G_5\), \(\mathsf{ct}^*\) and \(m_b\) are independent, therefore

\[
\mathsf{Adv}^{G_5}(\mathcal{A}) = 0.
\]

Combining all bounds above completes the proof. \(\square\)

**Security Analysis in the QROM.**

*Proof.* We proceed with a sequence of games, where \(G_3\), \(G_4\), \(G_5\) are given in detail in Fig. 16.

**Game \(G_0\).** Game \(G_0\) is the initial IND-LCK-SCPA security game. Notably, the combined public key \(\mathsf{cpk}^*\) output by the adversary must be of the form \(\mathsf{cpk}^* = (\mathsf{seed}_{\mathsf{pk}}^*, \mathbf{t}_c^*)\), where \(\mathsf{seed}_{\mathsf{pk}}\) is the seed in \(\mathsf{pk}_s^*\) used to generate the matrix \(\mathbf{A}\). Otherwise the game aborts, as this would imply \(\mathsf{pk}'_s \neq \mathsf{pk}_s^*\). That is,

\[
\mathsf{Adv}^{\mathsf{IND\text{-}LCK\text{-}SCPA}}_{\mathsf{AFS\text{-}PKE\text{-}BW}}(\mathcal{A}) = \mathsf{Adv}^{G_0}(\mathcal{A}).
\]

**Game \(G_1\).** In this game, we modify how the random oracle \(\mathsf{G}\) is simulated. That is, we first sample \((\mathsf{seed}_{\mathsf{pk}}, \mathbf{A}) \xleftarrow{\$} \{0,1\}^{256} \times \mathcal{R}_q^{k \times k}\) and a \(2q_G\)-wise independent function \(\hat{\mathsf{G}} : \{0,1\}^{256} \times \mathcal{R}_q^{k \times k}\). Then we define \(\mathsf{G}(x) = \hat{\mathsf{G}}(x) + \mathbf{A} - \mathbf{M}\) for every \(x \in \{0,1\}^{256}\), where \(\mathbf{M} = \mathsf{G}'(\mathsf{seed}_A)\). Using Lemma 5.5, a \(2(q_G + 1)\)-wise independent function \(\hat{\mathsf{G}}\) is perfectly indistinguishable from a random oracle to any adversary \(\mathcal{A}\) making at most \((q_G + 1)\) oracle queries (including the implicit query \(\hat{\mathsf{G}}(\mathsf{seed}_A)\) made by the challenger). Therefore, \(\mathsf{G}\) is also perfectly indistinguishable from a random oracle for the adversary \(\mathcal{A}\). Notably, we have \(\mathsf{G}(\mathsf{seed}_{\mathsf{pk}}) = \mathbf{A}\) and \(\mathbf{A}\) is uniformly random sampled in this game and

\[
\Pr[G_0^{\mathcal{A}} \Rightarrow 1] = \Pr[G_1^{\mathcal{A}} \Rightarrow 1].
\]

**Game \(G_2\).** In this game, we replace \((\mathbf{s}_s^*, \mathbf{e}_s^*) \leftarrow \mathsf{G}'(\mathsf{seed}_s^*)\) with uniformly random \((\mathbf{s}_s^*, \mathbf{e}_s^*) \xleftarrow{\$} \mathcal{B}_{\eta_1}^k \times \mathcal{B}_{\eta_1}^k\). Since \(\mathsf{seed}_s^* \xleftarrow{\$} \{0,1\}^{\lambda}\) is uniformly random from the adversary's perspective, by Lemma 5.6, we have

\[
\left\lvert \mathsf{Adv}^{G_1}(\mathcal{A}) - \mathsf{Adv}^{G_2}(\mathcal{A}) \right\rvert \le \frac{q_{\mathsf{G}'}}{\sqrt{2^{\lambda}}} .
\]

**Game \(G_3\).** In game \(G_3\), \(\mathbf{t}_s^* = \mathbf{A}\mathbf{s}_s^* + \mathbf{e}_s^*\) is sampled uniformly at random. For any adversary that can distinguish between \(G_2\) and \(G_3\), there exists an adversary \(\mathcal{B}\) that can solve the \(\mathsf{MLWE}(\mathcal{B}_{\eta_1}, k, k, q)\) problem. Therefore, we have

\[
\left\lvert \mathsf{Adv}^{G_2}(\mathcal{A}) - \mathsf{Adv}^{G_3}(\mathcal{A}) \right\rvert \le \mathsf{Adv}^{\mathsf{MLWE}}_{\mathcal{B}_{\eta_1},k,k,q}(\mathcal{B}).
\]

<!-- PDF page 49 -->

**IND-LCK-SCPA Game \(G_3\), \(G_4\)**

1: \(\mathsf{cn} = -1\) &emsp;&emsp; //\(G_4\) \
2: \((i, b) \xleftarrow{\$} ([q_{\mathsf{G}'}] \times \{0,1\}) \cup \{(q, 0)\}\) &emsp;&emsp; //\(G_4\) \
3: \(\mathbf{A} \xleftarrow{\$} \mathcal{R}_q^{k \times k}\) \
4: \(\mathsf{pk}_s^* = (\mathsf{seed}_{\mathsf{pk}}^*, \mathbf{t}_s^*) \xleftarrow{\$} \{0,1\}^{256} \times \mathcal{R}_q^k\) \
5: \((\mathbf{s}_e^*, \mathbf{e}_e^*) \xleftarrow{\$} \mathcal{B}_{\eta_1}^k \times \mathcal{B}_{\eta_1}^k\) &emsp;&emsp; //\(G_4\) \
6: \(\mathbf{t}_e^* = \mathbf{A}\mathbf{s}_e^* + \mathbf{e}_e^*\) &emsp;&emsp; //\(G_4\) \
7: \((\mathsf{cpk}^*, m_0, m_1) \leftarrow \mathcal{A}^{\lvert\mathsf{G}'\rangle,\lvert\mathsf{G}\rangle}(\mathsf{pk}_s^*)\) &emsp;&emsp; //\(G_3\) \
8: \((\mathsf{cpk}^*, m_0, m_1) \leftarrow \mathcal{A}^{\lvert\mathsf{G}'_i\rangle,\lvert\mathsf{G}\rangle}(\mathsf{pk}_s^*)\) &emsp;&emsp; //\(G_4\) \
9: \(b \xleftarrow{\$} \{0,1\}\) \
10: \(\mathsf{ct}^* \xleftarrow{\$} \mathsf{Enc}_{\mathsf{AFS}}(\mathsf{cpk}^*, m_b)\) \
11: \((b', \mathsf{seed}'_e) \leftarrow \mathcal{A}^{\lvert\mathsf{G}'\rangle,\lvert\mathsf{G}\rangle}(\mathsf{pk}_s^*, \mathsf{ct}^*)\) &emsp;&emsp; //\(G_3\) \
12: \((b', \mathsf{seed}'_e) \leftarrow \mathcal{A}^{\lvert\mathsf{G}'_i\rangle,\lvert\mathsf{G}\rangle}(\mathsf{pk}_s^*, \mathsf{ct}^*)\) &emsp;&emsp; //\(G_4\) \
13: **parse** \((\mathsf{seed}_{\mathsf{pk}}^*, \mathbf{t}_c^*) \leftarrow \mathsf{cpk}^*\) \
14: **if** \(\mathbf{t}_c^* - \mathbf{t}_e^* \neq \mathbf{t}_s^*\) : **abort** &emsp;&emsp; //\(G_4\) \
15: **return** \(b' ? = b\) &emsp;&emsp; //\(G_4\) \
16: \((\mathbf{s}'_e, \mathbf{e}'_e) \leftarrow \mathsf{G}'(\mathsf{seed}'_e)\) \
17: \(\mathbf{t}'_e \leftarrow \mathbf{A}\mathbf{s}'_e + \mathbf{e}'_e\) \
18: **if** \(\mathbf{t}_c^* - \mathbf{t}'_e \neq \mathbf{t}_s^*\) : **abort** \
19: **return** \(b' ? = b\)

**IND-LCK-SCPA Game \(G_5\)**

1: \(\mathsf{cn} = -1\) \
2: \((i, b) \xleftarrow{\$} ([q_{\mathsf{G}'}] \times \{0,1\}) \cup \{(q, 0)\}\) \
3: \((\mathbf{A}, \mathsf{seed}_{\mathsf{pk}}^*) \xleftarrow{\$} \mathcal{R}_q^{k \times k} \times \{0,1\}^{256}\) \
4: \(\mathbf{t}_c^* \xleftarrow{\$} \mathcal{R}_q^k\) \
5: \((\mathbf{s}_e^*, \mathbf{e}_e^*) \xleftarrow{\$} \mathcal{B}_{\eta_1}^k \times \mathcal{B}_{\eta_1}^k\) \
6: \(\mathbf{t}_e^* = \mathbf{A}\mathbf{s}_e^* + \mathbf{e}_e^*\) \
7: \(\mathsf{pk}_s^* = (\mathsf{seed}_{\mathsf{pk}}^*, \mathbf{t}_c^* - \mathbf{t}_e^*)\) \
8: \((m_0, m_1) \leftarrow \mathcal{A}^{\lvert\mathsf{G}'_i\rangle,\lvert\mathsf{G}\rangle}(\mathsf{pk}_s^*)\) \
9: \(b \xleftarrow{\$} \{0,1\}\) \
10: \(\mathsf{cpk}^* = (\mathsf{seed}_{\mathsf{pk}}^*, \mathbf{t}_c^*)\) \
11: \(\mathsf{ct}^* \xleftarrow{\$} \mathsf{Enc}_{\mathsf{AFS}}(\mathsf{cpk}^*, m_b)\) \
12: \((b', \mathsf{seed}'_e) \leftarrow \mathcal{A}^{\lvert\mathsf{G}'_i\rangle,\lvert\mathsf{G}\rangle}(\mathsf{pk}_s^*, \mathsf{ct}^*)\) \
13: **return** \(b' ? = b\)

**\(\mathsf{G}'(\mathsf{seed})\)**

1: random oracle

**\(\mathsf{G}(\mathsf{seed}_{\mathsf{pk}})\)**

1: simulates as \(G_1\)

**\(\mathsf{G}'_i(\mathsf{seed})\)**

1: \(\mathsf{cn} \leftarrow \mathsf{cn} + 1\) \
2: **if** \(\mathsf{cn} \ge i + b \ \wedge \ \mathsf{seed} = \mathsf{seed}_{i+1}\) : \
3: &emsp;&emsp;\(\mathsf{seed}_{i+1}\) is the measurement outcome \
4: &emsp;&emsp;of \(\mathcal{A}\)'s \((i+1)\)-th query input register \
5: &emsp;&emsp;**return** \((\mathbf{s}_e^*, \mathbf{e}_e^*)\) \
6: **return** \(\mathsf{G}'(\mathsf{seed})\)

**Fig. 16.** \(G_3\)-\(G_5\) for the IND-LCK-SCPA security of AFS-PKE-BW in the QROM

Let \(C^{\lvert\mathsf{G}'\rangle}\) be an oracle algorithm that perfectly simulates Game \(G_3\) for the adversary \(\mathcal{A}\). Internally, it samples a random oracle \(\mathsf{G}'\), a bit \(b\), a matrix \(\mathbf{A}\), and a static public key \(\mathsf{pk}_s^* = (\mathsf{seed}_{\mathsf{pk}}^*, \mathbf{t}_s^*)\), and computes the corresponding challenge ciphertext \(\mathsf{ct}^*\) as \(G_3\). Let \(\mathsf{cpk}^* = (\mathsf{seed}_{\mathsf{pk}}^*, \mathbf{t}_c^*)\), \((\mathsf{seed}'_e, b')\) denote the adversary's output. Let \(x = \mathsf{seed}'_e\), \(y = (y_0, y_1) = \mathsf{G}'(\mathsf{seed}'_e)\), and \(z = (z_1, z_2, z_3, z_4) = (\mathbf{A}, \mathbf{t}_c^* - \mathbf{t}_s^*, b, b')\). \(C\) finally outputs \((x, z)\). Define the predicates \(V_1(x, y, z) = [\, z_1 y_0 + y_1 =? z_2 \,]\) and \(V_2(x, y, z) = [\, z_3 =? z_4 \,]\), and let \(V := V_1 \wedge V_2\). This predicate \(V\) captures the adversary's success condition. Hence, \(\mathsf{Adv}^{G_3}(\mathcal{A}) = \sum_{x_0} \Pr_{\mathsf{G}'}\big[x = x_0 \wedge V(x, \mathsf{G}'(x), z) = 1 : (x, z) \leftarrow C^{\mathsf{G}'}\big] \cdot \lvert 1 - 1/2 \rvert\).

Let \(S^C(\mathit{\Theta})\) be an oracle algorithm that randomly samples a pair \((i, b) \in ([q] \times \{0,1\}) \cup \{(q, 0)\}\), runs \(C^{\lvert\mathsf{G}'\rangle}\) until the \((i+1)\)-th query, measures the query input registers to obtain \(x\), continues to run \(C^{\lvert\mathsf{G}'\rangle}\) until the \((i+b+1)\)-th \(\mathsf{G}'\)-query, reprograms \(\mathsf{G}'\) to \(\mathsf{G}'_{x\mathit{\Theta}}\) (where \(\mathsf{G}'_{x\mathit{\Theta}}(x) = \mathit{\Theta}\) and \(\mathsf{G}'_{x\mathit{\Theta}}(x') = \mathsf{G}'(x')\) for all \(x' \neq x\)), and runs \(C^{\lvert\mathsf{G}'_{x\mathit{\Theta}}\rangle}\) until the end to output \(z\). Let \(y = (y_0, y_1) = \mathsf{G}'(x) = \mathit{\Theta}\), and \(z = (z_1, z_2, z_3, z_4) = (\mathbf{A}, \mathbf{t}_c^* - \mathbf{t}_s^*, b, b')\). \(C\) finally outputs \((x, z)\). Sampling \(\mathit{\Theta} = (\mathbf{s}_e^*, \mathbf{e}_e^*) \xleftarrow{\$} \mathcal{B}_{\eta_1}^k \times \mathcal{B}_{\eta_1}^k\) and a random oracle \(\mathsf{G}'\), \(S^C(\mathit{\Theta})\) perfectly simulates Game \(G_4\) (shown in Fig. 16). And we have \(\mathsf{Adv}^{G_4}(\mathcal{A}) = \sum_{x_0} \Pr_{\mathit{\Theta}}\big[x = x_0 \wedge V(x, \mathit{\Theta}, z) = 1 : (x, z) \leftarrow S^C(\mathit{\Theta})\big] \cdot \lvert 1 - 1/2 \rvert\).

<!-- PDF page 50 -->

According to Lemma 5.11, we have \(\sum_{x_0} \Pr_{\mathsf{G}'}\big[x = x_0 \wedge V(x, \mathsf{G}'(x), z) = 1 : (x, z) \leftarrow C^{\mathsf{G}'}\big] \le (2q_{\mathsf{G}'} + 1)^2 \sum_{x_0} \Pr_{\Theta}\big[x = x_0 \wedge V(x, \Theta, z) = 1 : (x, z) \leftarrow S^C(\Theta)\big]\). Therefore, we have

\[
\mathsf{Adv}^{G_3}(\mathcal{A}) \le (2q_{\mathsf{G}'} + 1)^2 \mathsf{Adv}^{G_4}(\mathcal{A}).
\]

**Game \(G_5\).** In this game, we modify the challenger's behavior as illustrated in Fig. 16. Notably, if Game \(G_4\) does not abort, we have \(\mathsf{cpk}^* = (\mathsf{seed}_{\mathsf{pk}}^*, \mathbf{t}_e^* + \mathbf{t}_s^*)\), therefore the challenger can directly uses \(\mathsf{cpk}^*\) to compute the challenge ciphertext \(\mathsf{ct}^*\). In this game, we first sample \(\mathbf{t}_c^* \xleftarrow{\$} \mathcal{R}_q^k\) and then set \(\mathbf{t}_s^* := \mathbf{t}_c^* - \mathbf{t}_e^*\). We then use \(\mathsf{cpk}^* := (\mathsf{seed}_{\mathsf{pk}}^*, \mathbf{t}_c^*)\) to compute the challenge ciphertext \(\mathsf{ct}_b\).

Any adversary \(\mathcal{A}\) that wins Game \(G_4\) can be used to build an adversary \(\mathcal{A}'\) that wins Game \(G_5\) with the same advantage. Concretely, the adversary \(\mathcal{A}'\) uses \((\mathsf{pk}_s^*, \mathsf{ct}^*)\) and its oracles to simulate Game \(G_4\) for \(\mathcal{A}\) and outputs the bit returned by \(\mathcal{A}\). The simulation is perfect whenever Game \(G_4\) does not abort, and thus a win of \(\mathcal{A}\) in \(G_4\) implies a win of \(\mathcal{A}'\) in \(G_5\). Therefore,

\[
\mathsf{Adv}^{G_4}(\mathcal{A}) \le \mathsf{Adv}^{G_5}(\mathcal{A}).
\]

**Game \(G_6\).** In Game \(G_6\), the values \(\mathbf{u} = \mathbf{A}^T \mathbf{r} + \mathbf{e}_1\) and \(v = \mathbf{t}_c^{*T} \mathbf{r} + e_2\) in the challenge ciphertext \(\mathsf{ct}^*\) are replaced by uniformly random values \(\mathbf{u} \xleftarrow{\$} \mathcal{R}_q^k\) and \(v \xleftarrow{\$} \mathcal{R}_q\). Note that adding any fixed value \(\lfloor \frac{q}{2} \rceil m\) to \(v\) preserves the uniform distribution over \(\mathcal{R}_q\). For any adversary that can distinguish Game \(G_5\) from Game \(G_6\), we can construct an adversary \(\mathcal{C}\) against \(\mathsf{MLWE}(\mathcal{B}_{\eta_1}, k+1, k, q)\) such that

\[
\left\lvert \mathsf{Adv}^{G_5}(\mathcal{A}) - \mathsf{Adv}^{G_6}(\mathcal{A}) \right\rvert \le \mathsf{Adv}^{\mathsf{MLWE}}_{\mathcal{B}_{\eta_1},k+1,k,q}(\mathcal{C}).
\]

In game \(G_6\), \(\mathsf{ct}^*\) and \(m_b\) are independent, therefore

\[
\mathsf{Adv}^{G_6}(\mathcal{A}) = 0.
\]

Combining all bounds above completes the proof. \(\square\)

**Theorem 7.4 (IND-S(E)CPA Security of AFS-PKE-BW in the QROM).** We model the hash function \(\mathsf{G}\) as a quantum-accessible random oracle. For any adversary \(\mathcal{A}\) against either the IND-ECPA or the IND-SCPA security of AFS-PKE-BW that makes at most \(q_{\mathsf{G}}\) quantum queries to \(\mathsf{G}\), there exist adversaries \(\mathcal{B}\), \(\mathcal{C}\), and \(\mathcal{D}\) running in time comparable to that of \(\mathcal{A}\) such that

\[
\mathsf{Adv}^{\mathsf{IND\text{-}S(E)CPA}}_{\mathsf{AFS\text{-}PKE\text{-}BW}}(\mathcal{A}) \le \mathsf{Adv}^{\mathsf{MLWE}}_{\mathcal{B}_{\eta_1},k,k,q}(\mathcal{B}) + \mathsf{Adv}^{\mathsf{MLWE}}_{\mathcal{B}_{\eta_1},k+1,k,q}(\mathcal{C}) + \mathsf{Adv}^{\mathsf{IND\text{-}PRG}}_{\mathsf{G}'}(\mathcal{D}).
\]

The proofs of IND-ECPA and IND-SCPA security for AFS-PKE-BW follow the standard IND-CPA analysis of the underlying BW-KEM.PKE scheme. We give the proof in the QROM, which immediately implies the corresponding same ROM bound.

*Proof.* Since the proofs of IND-ECPA and IND-SCPA security are similar, we briefly outline the argument for IND-ECPA here. We proceed with a sequence of games, where \(G_3\)-\(G_5\) are given in detail in Fig. 17.

**Game \(G_0\).** Game \(G_0\) is the initial IND-ECPA security game. Therefore, we have

\[
\mathsf{Adv}^{\mathsf{IND\text{-}ECPA}}_{\mathsf{AFS\text{-}PKE\text{-}BW}}(\mathcal{A}) = \left\lvert \Pr[G_0^{\mathcal{A}} \Rightarrow 1] - \frac{1}{2} \right\rvert .
\]

**Game \(G_1\).** In this game, we modify how the random oracle \(\mathsf{G}\) is simulated. That is, we first sample \((\mathsf{seed}_{\mathsf{pk}}, \mathbf{A}) \xleftarrow{\$} \{0,1\}^{256} \times \mathcal{R}_q^{k \times k}\) and a \(2q_G\)-wise independent function \(\mathsf{G}' : \{0,1\}^{256} \times \mathcal{R}_q^{k \times k}\). Then we define \(\mathsf{G}(x) = \mathsf{G}'(x) + \mathbf{A} - \mathbf{M}\) for every \(x \in \{0,1\}^{256}\), where \(\mathbf{M} = \mathsf{G}'(\mathsf{seed}_A)\). Using Lemma 5.5, a \(2(q_G + 1)\)-wise independent function \(\mathsf{G}'\) is perfectly indistinguishable from a random oracle to any adversary \(\mathcal{A}\) making at most \((q_G + 1)\) oracle queries (including the implicit query \(\mathsf{G}'(\mathsf{seed}_A)\) made by the challenger). Therefore, \(\mathsf{G}\) is also perfectly indistinguishable from a random oracle for the adversary \(\mathcal{A}\). Notably, we have \(\mathsf{G}(\mathsf{seed}_{\mathsf{pk}}) = \mathbf{A}\) in this game and

\[
\Pr[G_0^{\mathcal{A}} \Rightarrow 1] = \Pr[G_1^{\mathcal{A}} \Rightarrow 1].
\]

<!-- PDF page 51 -->

**IND-ECPA Game \(G_3\):**

1: &emsp;\((\mathsf{pk}_s^*, \mathsf{sk}_s^*) \xleftarrow{\$} \mathsf{SKeyGen}(1^\lambda)\) \
2: &emsp;**parse** \((\mathsf{seed}_{\mathsf{pk}}^*, \mathbf{t}_s^*) \leftarrow \mathsf{pk}_s^*\) \
3: &emsp;\(\mathbf{t}_e^* \xleftarrow{\$} \mathcal{R}_q^k\) \
4: &emsp;\(\mathsf{pk}_e^* = (\mathsf{seed}_{\mathsf{pk}}^*, \mathbf{t}_e^*)\) \
5: &emsp;\(\mathsf{cpk}^* = (\mathsf{seed}_{\mathsf{pk}}^*, \mathbf{t}_s^* + \mathbf{t}_e^*)\) \
6: &emsp;\((m_0, m_1) \leftarrow \mathcal{A}^{\vert\mathsf{G}\rangle}(\mathsf{cpk}^*, \mathsf{pk}_s^*, \mathsf{pk}_e^*, \mathsf{sk}_s^*)\) \
7: &emsp;\(b \xleftarrow{\$} \{0, 1\}\) \
8: &emsp;\(\mathsf{ct}^* \xleftarrow{\$} \mathsf{Enc}_{\mathsf{AFS}}(\mathsf{cpk}^*, m_b)\) \
9: &emsp;\(b' \leftarrow \mathcal{A}^{\vert\mathsf{G}\rangle}(\mathsf{cpk}^*, \mathsf{pk}_s^*, \mathsf{pk}_e^*, \mathsf{sk}_s^*, \mathsf{ct}^*)\) \
10: &emsp;**return** \(b'? = b\)

\(\mathsf{G}(\mathsf{seed}_{\mathsf{pk}})\)

1: &emsp;simulates as \(G_1\)

**IND-ECPA Game \(G_4\)-\(G_5\):**

1: &emsp;\((\mathsf{pk}_s^*, \mathsf{sk}_s^*) \xleftarrow{\$} \mathsf{SKeyGen}(1^\lambda)\) \
2: &emsp;**parse** \((\mathsf{seed}_{\mathsf{pk}}^*, \mathbf{t}_s^*) \leftarrow \mathsf{pk}_s^*\) \
3: &emsp;\(\mathbf{t}_c^* \xleftarrow{\$} \mathcal{R}_q^k\) \
4: &emsp;\(\mathsf{cpk}^* = (\mathsf{seed}_{\mathsf{pk}}^*, \mathbf{t}_c^*)\) \
5: &emsp;\(\mathsf{pk}_e^* = (\mathsf{seed}_{\mathsf{pk}}^*, \mathbf{t}_c^* - \mathbf{t}_s^*)\) \
6: &emsp;\((m_0, m_1) \leftarrow \mathcal{A}^{\vert\mathsf{G}\rangle}(\mathsf{cpk}^*, \mathsf{pk}_s^*, \mathsf{pk}_e^*, \mathsf{sk}_s^*)\) \
7: &emsp;\(b \xleftarrow{\$} \{0, 1\}\) \
8: &emsp;\(\mathsf{ct}^* \xleftarrow{\$} \mathsf{Enc}_{\mathsf{AFS}}(\mathsf{cpk}^*, m_b)\) &emsp; //\(G_4\) \
9: &emsp;\(\mathbf{u} \xleftarrow{\$} \mathcal{R}_q^k,\ \mathsf{ct}_1 = \mathsf{Compress}_q(\mathbf{u}, d_u)\) &emsp; //\(G_5\) \
10: &emsp;\(v \xleftarrow{\$} \mathcal{R}_q,\ \mathsf{ct}_2 = \mathsf{Compress}_q(v, d_v)\) &emsp; //\(G_5\) \
11: &emsp;\(\mathsf{ct}^* = (\mathsf{ct}_1, \mathsf{ct}_2)\) &emsp; //\(G_5\) \
12: &emsp;\(b' \leftarrow \mathcal{A}^{\vert\mathsf{G}\rangle}(\mathsf{cpk}^*, \mathsf{pk}_s^*, \mathsf{pk}_e^*, \mathsf{sk}_s^*, \mathsf{ct}^*)\) \
13: &emsp;**return** \(b'? = b\)

**Fig. 17.** \(G_3\)-\(G_5\) for the IND-ECPA security proofs of AFS-PKE-BW.

**Game \(G_2\).** In this game, we replace \((\mathbf{s}_e^*, \mathbf{e}_e^*) \leftarrow \mathsf{G}'(\mathsf{seed}_e^*)\) with uniformly random \((\mathbf{s}_e^*, \mathbf{e}_e^*) \xleftarrow{\$} \mathcal{B}_{\eta_1}^k \times \mathcal{B}_{\eta_1}^k\). For any adversary \(\mathcal{A}\) that can distinguish between Games \(G_1\) and \(G_2\), we construct an adversary \(\mathcal{D}\) against the IND-PRG security of \(\mathsf{G}'\). Adversary \(\mathcal{D}\) receives \(y_b\), where \(y_0\) is the real PRG output computed from a random seed, and \(y_1\) is a truly random value from the output space of \(\mathsf{G}'\). Adversary \(\mathcal{D}\) perfectly simulates Game \(G_2\) except that it uses \(y_b\) as \((\mathbf{s}_e^*, \mathbf{e}_e^*)\) to compute \((\mathsf{pk}_e^*, \mathsf{sk}_e^*)\). When \(b = 0\), \(\mathcal{D}\) perfectly simulates \(G_1\) and when \(b = 1\), \(\mathcal{D}\) perfectly simulates \(G_2\). That is, \(\Pr[G_1^{\mathcal{A}} \Rightarrow 1] = \Pr[\mathcal{D} \Rightarrow 1 \mid b = 0]\) and \(\Pr[G_2^{\mathcal{A}} \Rightarrow 1] = \Pr[\mathcal{D} \Rightarrow 1 \mid b = 1]\). Therefore,

\[
\left\lvert \Pr[G_1^{\mathcal{A}} \Rightarrow 1] - \Pr[G_2^{\mathcal{A}} \Rightarrow 1] \right\rvert \le \mathsf{Adv}_{\mathsf{G}'}^{\mathsf{IND\text{-}PRG}}(\mathcal{D}).
\]

**Game \(G_3\).** In this game, we replace \(\mathbf{t}_e^* = \mathbf{A}\mathbf{s}_e^* + \mathbf{e}_e^*\) in \(\mathsf{pk}_e^*\) with a uniformly random value \(\mathbf{t}_e^* \xleftarrow{\$} \mathcal{R}_q^k\). For any adversary \(\mathcal{A}\) that can distinguish between \(G_2\) and \(G_3\), we can construct an adversary \(\mathcal{B}\) that solves the \(\mathsf{MLWE}(\mathcal{B}_{\eta_1}, k, k, q)\) problem. Therefore, we have

\[
\left\lvert \Pr[G_2^{\mathcal{A}} \Rightarrow 1] - \Pr[G_3^{\mathcal{A}} \Rightarrow 1] \right\rvert \le \mathsf{Adv}_{\mathcal{B}_{\eta_1}, k, k, q}^{\mathsf{MLWE}}(\mathcal{B}).
\]

**Game \(G_4\).** In this game, we re-express several elements of \(G_3\) in an equivalent manner. Specifically, the polynomial vector \(\mathbf{t}_c^*\) in \(\mathsf{cpk}^*\) is sampled uniformly at random, and the ephemeral public key is defined as \(\mathsf{pk}_e^* = (\mathsf{seed}_{\mathsf{pk}}^*, \mathbf{t}_c^* - \mathbf{t}_s^*)\). The distribution of \(\mathbf{t}_e^*\) and \(\mathbf{t}_c^*\) in \(G_3\) is identical to that in \(G_4\). Thus,

\[
\Pr[G_3^{\mathcal{A}} \Rightarrow 1] = \Pr[G_4^{\mathcal{A}} \Rightarrow 1].
\]

**Game \(G_5\).** In this game, the values \(\mathbf{u} = \mathbf{A}^T\mathbf{r} + \mathbf{e}_1\) and \(v = \mathbf{t}_c^{*T}\mathbf{r} + e_2\) in the challenge ciphertext \(\mathsf{ct}^*\) are replaced by uniformly random \(\mathbf{u} \xleftarrow{\$} \mathcal{R}_q^k\) and \(v \xleftarrow{\$} \mathcal{R}_q\) (adding any fixed \(\lfloor \frac{q}{2} \rceil m\) to \(v\) preserves uniformity). Similarly, for any adversary that can distinguish between \(G_4\) and \(G_5\), we can construct an adversary \(\mathcal{C}\) against the \(\mathsf{MLWE}(\mathcal{B}_{\eta_1}, k+1, k, q)\) problem. That is, we have

\[
\left\lvert \Pr[G_4^{\mathcal{A}} \Rightarrow 1] - \Pr[G_5^{\mathcal{A}} \Rightarrow 1] \right\rvert \le \mathsf{Adv}_{\mathcal{B}_{\eta_1}, k+1, k, q}^{\mathsf{MLWE}}(\mathcal{C}).
\]

In this game, \(\mathsf{ct}^*\) and \(m_b\) are independent. Therefore,

\[
\Pr[G_5^{\mathcal{A}} \Rightarrow 1] = \frac{1}{2}.
\]

Combining all bounds above completes the proof. \(\square\)

<!-- PDF page 52 -->

### 7.2 AFS-KEM-BW

Based on AFS-PKE-BW, the AFS-KEM-BW is obtained by applying our \(\mathsf{FO}_{\mathsf{AFS}}\) transform (shown in Fig. 11). The transform upgrades the CPA security of AFS-PKE-BW to the corresponding CPA/CCA security of AFS-KEM-BW. For AFS-KEM-BW, the properties of perfect ExtractPK-correctness, ephemeral key generation equivalence, min-entropy of the combined public key, and \(\gamma\)-spreadness<sup>11</sup> hold directly. The analyses of the SPK-Bind, RSPK-Bind, and Key-Coll security of AFS-KEM-BW given in Theorems 7.5, 7.6, and 7.7.

**Theorem 7.5 (SPK-Bind Security of AFS-KEM-BW in the ROM/QROM).** Let \(q_{\mathsf{G}'}\) be the number of queries made by the adversary to the random oracle \(\mathsf{G}'\), and let \(p_{\eta_1} := \max_x \Pr[\mathrm{CBD}_{\eta_1} = x] = \frac{\binom{2\eta_1}{\eta_1}}{2^{2\eta_1}}\). For any PPT adversary \(\mathcal{A}\) in the ROM, we have

\[
\mathsf{Adv}_{\mathsf{AFS\text{-}KEM\text{-}BW}}^{\mathsf{SPK\text{-}Bind}}(\mathcal{A}) \le 2^{-\lambda} + (q_{\mathsf{G}'} + 1)p_{\eta_1}^{kn}.
\]

For any QPT adversary \(\mathcal{A}\) making at most \(q_{\mathsf{G}'}\) quantum queries to \(\mathsf{G}'\) in the QROM, we have

\[
\mathsf{Adv}_{\mathsf{AFS\text{-}KEM\text{-}BW}}^{\mathsf{SPK\text{-}Bind}}(\mathcal{A}) \le 2^{-\lambda} + O((q_{\mathsf{G}'} + 1)^2 p_{\eta_1}^{kn}).
\]

*Proof.* Recall that in the SPK-Bind security game, the adversary receives \((\mathsf{cpk}^*, \mathsf{seed}_e^*, \mathsf{pk}_s^*, \mathsf{sk}_s^*, \overline{\mathsf{pk}}_s^*, \overline{\mathsf{sk}}_s^*)\) and outputs a seed \(\mathsf{seed}'\). Then, the challenger computes \((\mathsf{pk}_e', \mathsf{sk}_e') \leftarrow \mathsf{EKeyGen}_c(\mathsf{cpk}^*, \mathsf{seed}')\) and \(\mathsf{pk}_s' \leftarrow \mathsf{ExtractPK}(\mathsf{cpk}^*, \mathsf{pk}_e')\). The adversary wins if either \(\mathsf{pk}_s' = \overline{\mathsf{pk}}_s^*\), or \(\mathsf{seed}' \neq \mathsf{seed}_e^*\) and \(\mathsf{pk}_s' = \mathsf{pk}_s^*\).

First, consider the case where \(\mathsf{pk}_s' = \overline{\mathsf{pk}}_s^*\). By the construction of AFS-KEM-BW, the static public key contains the seed component \(\mathsf{seed}_{\mathsf{pk}}\) used to generate the matrix \(\mathbf{A}\). Moreover, the seed component \(\mathsf{seed}_{\mathsf{pk}}'\) in \(\mathsf{pk}_s'\) is the same as the \(\mathsf{seed}_{\mathsf{pk}}^*\) in the static public key \(\mathsf{pk}_s^*\). Therefore, for \(\mathsf{pk}_s'\) to equal \(\overline{\mathsf{pk}}_s^*\), it is necessary that \(\mathsf{seed}_{\mathsf{pk}}^* = \overline{\mathsf{seed}}_{\mathsf{pk}}^*\), where \(\overline{\mathsf{seed}}_{\mathsf{pk}}^*\) denotes the corresponding seed component contained in \(\overline{\mathsf{pk}}_s^*\). Since \(\mathsf{seed}_{\mathsf{pk}}^*\) and \(\overline{\mathsf{seed}}_{\mathsf{pk}}^*\) are independently sampled uniform \(\lambda\)-bit strings, this event occurs with probability at most \(2^{-\lambda}\).

Second, consider the case where \(\mathsf{seed}' \neq \mathsf{seed}_e^*\) and \(\mathsf{pk}_s' = \mathsf{pk}_s^*\). Write \((\mathbf{s}_e^*, \mathbf{e}_e^*) = \mathsf{G}'(\mathsf{seed}_e^*)\), \((\mathbf{s}_e', \mathbf{e}_e') = \mathsf{G}'(\mathsf{seed}')\), and \(\mathbf{A} = \mathsf{G}(\mathsf{seed}_{\mathsf{pk}}^*)\). By construction, \(\mathsf{cpk}^* = (\mathsf{seed}_{\mathsf{pk}}^*, \mathbf{t}_c^*)\) with \(\mathbf{t}_c^* = \mathbf{t}_s^* + \mathbf{t}_e^* \bmod q\), where \(\mathbf{t}_e^* = \mathbf{A}\mathbf{s}_e^* + \mathbf{e}_e^* \bmod q\). On input \(\mathsf{seed}'\), the challenger computes \(\mathbf{t}_e' = \mathbf{A}\mathbf{s}_e' + \mathbf{e}_e' \bmod q\) and extracts \(\mathsf{pk}_s' = (\mathsf{seed}_{\mathsf{pk}}^*, \mathbf{t}_s')\) with \(\mathbf{t}_s' = \mathbf{t}_c^* - \mathbf{t}_e' \bmod q\). Thus, \(\mathsf{pk}_s' = \mathsf{pk}_s^*\) implies \(\mathbf{t}_s' = \mathbf{t}_s^*\), and hence \(\mathbf{t}_e' = \mathbf{t}_e^* \bmod q\). Equivalently, \(\mathbf{A}\mathbf{s}_e' + \mathbf{e}_e' = \mathbf{t}_e^* \bmod q\). Thus, the second case can occur only if a fresh seed \(\mathsf{seed}' \neq \mathsf{seed}_e^*\) generates the same ephemeral public-key component as \(\mathsf{seed}_e^*\).

For every fresh seed \(\mathsf{seed}' \neq \mathsf{seed}_e^*\), the pair \((\mathbf{s}_e', \mathbf{e}_e')\) is sampled independently according to \(\mathsf{G}'\). In particular, \(\mathbf{e}_e' \xleftarrow{\$} \mathcal{B}_{\eta_1}^k\) consists of \(kn\) independent coefficients sampled from \(\mathrm{CBD}_{\eta_1}\). Hence, by the definition of \(p_{\eta_1} := \max_x \Pr[\mathrm{CBD}_{\eta_1} = x]\), we have \(\max_{\mathbf{e}_0} \Pr_{\mathbf{e}_e' \leftarrow \mathcal{B}_{\eta_1}^k}[\mathbf{e}_e' = \mathbf{e}_0] = p_{\eta_1}^{kn}\). Therefore, for the fixed values of \(\mathbf{A}\) and \(\mathbf{t}_e^*\), we have

\[
\begin{aligned}
&\Pr_{(\mathbf{s}_e', \mathbf{e}_e') \xleftarrow{\$} \mathcal{B}_{\eta_1}^k \times \mathcal{B}_{\eta_1}^k} [\mathbf{A}\mathbf{s}_e' + \mathbf{e}_e' = \mathbf{t}_e^* \bmod q] \\
&= \sum_{\mathbf{s} \in \mathcal{B}_{\eta_1}^k} \Pr_{\mathbf{s}_e' \xleftarrow{\$} \mathcal{B}_{\eta_1}^k} [\mathbf{s}_e' = \mathbf{s}] \cdot \Pr_{\mathbf{e}_e' \xleftarrow{\$} \mathcal{B}_{\eta_1}^k} [\mathbf{A}\mathbf{s} + \mathbf{e}_e' = \mathbf{t}_e^* \bmod q] \\
&= \sum_{\mathbf{s} \in \mathcal{B}_{\eta_1}^k} \Pr_{\mathbf{s}_e' \xleftarrow{\$} \mathcal{B}_{\eta_1}^k} [\mathbf{s}_e' = \mathbf{s}] \cdot \Pr_{\mathbf{e}_e' \xleftarrow{\$} \mathcal{B}_{\eta_1}^k} [\mathbf{e}_e' = \mathbf{t}_e^* - \mathbf{A}\mathbf{s} \bmod q] \\
&\le \sum_{\mathbf{s} \in \mathcal{B}_{\eta_1}^k} \Pr_{\mathbf{s}_e' \xleftarrow{\$} \mathcal{B}_{\eta_1}^k} [\mathbf{s}_e' = \mathbf{s}] \cdot p_{\eta_1}^{kn} \\
&= p_{\eta_1}^{kn}.
\end{aligned}
\]

Thus, for each fresh seed \(\mathsf{seed}' \neq \mathsf{seed}_e^*\), the probability that it generates the same ephemeral public-key component as \(\mathsf{seed}_e^*\) is at most \(p_{\eta_1}^{kn}\). Since the adversary makes at most \(q_{\mathsf{G}'}\) queries to \(\mathsf{G}'\) in

<sup>11</sup> \(\gamma\)-spreadness reduces to that of BW-KEM, since the combined public key \(\mathsf{cpk}\) follows the same structure as a valid BW-KEM public key.

<!-- PDF page 53 -->

the ROM and outputs one final seed, a union bound over at most \(q_{\mathsf{G}'} + 1\) candidate seeds shows that the second case occurs with probability at most \((q_{\mathsf{G}'} + 1)p_{\eta_1}^{kn}\). Combining the two cases, in the ROM we obtain

\[
\mathsf{Adv}_{\mathsf{AFS\text{-}KEM\text{-}BW}}^{\mathsf{SPK\text{-}Bind}}(\mathcal{A}) \le 2^{-\lambda} + (q_{\mathsf{G}'} + 1)p_{\eta_1}^{kn}.
\]

**QROM Analysis.** In the QROM, the same target-search event is bounded by the standard quantum search bound [BBBV97], replacing the second term by \(O((q_{\mathsf{G}'} + 1)^2 p_{\eta_1}^{kn})\). Combining the two cases, in the QROM we obtain

\[
\mathsf{Adv}_{\mathsf{AFS\text{-}KEM\text{-}BW}}^{\mathsf{SPK\text{-}Bind}}(\mathcal{A}) \le 2^{-\lambda} + O((q_{\mathsf{G}'} + 1)^2 p_{\eta_1}^{kn}).
\]

\(\square\)

**Theorem 7.6 (RSPK-Bind Security of AFS-KEM-BW in the ROM/QROM).** Let \(q_{\mathsf{G}'}\) be the number of queries made by the adversary to the random oracle \(\mathsf{G}'\), and let \(p_{\eta_1} := \max_x \Pr[\mathrm{CBD}_{\eta_1} = x] = \frac{\binom{2\eta_1}{\eta_1}}{2^{2\eta_1}}\). For any PPT adversary \(\mathcal{A}\) in the ROM, we have

\[
\mathsf{Adv}_{\mathsf{AFS\text{-}KEM\text{-}BW}}^{\mathsf{RSPK\text{-}Bind}}(\mathcal{A}) \le (q_{\mathsf{G}'} + 1)2^{-\lambda} + p_{\eta_1}^{kn}.
\]

For any QPT adversary \(\mathcal{A}\) making at most \(q_{\mathsf{G}'}\) quantum queries to \(\mathsf{G}'\), we have

\[
\mathsf{Adv}_{\mathsf{AFS\text{-}KEM\text{-}BW}}^{\mathsf{RSPK\text{-}Bind}}(\mathcal{A}) \le p_{\eta_1}^{kn} + \frac{3}{2}\sqrt{(q_{\mathsf{G}'} + 1)2^{-\lambda}}.
\]

*Proof.* Note that revealing \(\mathsf{seed}_e\) to the adversary does not give the adversary any additional advantage. Therefore, we may equivalently analyze a game in which \(\mathsf{seed}_e\) is sampled after \(\mathsf{cpk}\) is fixed and is not given to the adversary.

First, write \(\mathsf{pk}_s^* = (\mathsf{seed}_{\mathsf{pk}}^*, \mathbf{t}_s^*)\) and \(\mathsf{cpk} = (\mathsf{seed}_{\mathsf{pk}}, \mathbf{t}_c)\), where \(\mathsf{cpk}\) is output by the adversary. Let \(\mathbf{A} = \mathsf{G}(\mathsf{seed}_{\mathsf{pk}})\), and write \((\mathbf{s}_e, \mathbf{e}_e) = \mathsf{G}'(\mathsf{seed}_e)\), where \(\mathsf{seed}_e \xleftarrow{\$} \{0, 1\}^\lambda\). Since \(\mathsf{EKeyGen}_c\) computes \(\mathbf{t}_e = \mathbf{A}\mathbf{s}_e + \mathbf{e}_e \bmod q\), and ExtractPK outputs \(\mathsf{pk}_s' = (\mathsf{seed}_{\mathsf{pk}}, \mathbf{t}_c - \mathbf{t}_e \bmod q)\), the condition \(\mathsf{pk}_s' = \mathsf{pk}_s^*\) first implies \(\mathsf{seed}_{\mathsf{pk}} = \mathsf{seed}_{\mathsf{pk}}^*\), and then implies \(\mathbf{A}\mathbf{s}_e + \mathbf{e}_e = \mathbf{t}_c - \mathbf{t}_s^* \pmod q\).

We now bound the probability of this event in the ROM. Let \(S\) denote the set of inputs to \(\mathsf{G}'\) queried by the adversary before it outputs \(\mathsf{cpk}\). Since \(\mathsf{seed}_e\) is sampled uniformly after \(\mathsf{cpk}\) has been fixed, we have \(\Pr[\mathsf{seed}_e \in S] \le (q_{\mathsf{G}'} + 1)2^{-\lambda}\). Conditioned on \(\mathsf{seed}_e \notin S\), the value \(\mathsf{G}'(\mathsf{seed}_e)\) is fresh and independent of \(\mathsf{cpk}\). Thus, \((\mathbf{s}_e, \mathbf{e}_e) \xleftarrow{\$} \mathcal{B}_{\eta_1}^k \times \mathcal{B}_{\eta_1}^k\) independently of the fixed target \(\mathbf{t}_c - \mathbf{t}_s^*\). As in the second case of the proof of Theorem 7.5, for any fixed \(\mathbf{A}\) and any fixed target \(\mathbf{t}\), we have \(\Pr_{(\mathbf{s}_e, \mathbf{e}_e) \xleftarrow{\$} \mathcal{B}_{\eta_1}^k \times \mathcal{B}_{\eta_1}^k}[\mathbf{A}\mathbf{s}_e + \mathbf{e}_e = \mathbf{t} \bmod q] \le p_{\eta_1}^{kn}\). Applying this bound to \(\mathbf{t} = \mathbf{t}_c - \mathbf{t}_s^*\), we obtain \(\Pr[\mathsf{pk}_s' = \mathsf{pk}_s^*] \le q_{\mathsf{G}'} 2^{-\lambda} + p_{\eta_1}^{kn}\). Therefore, in the ROM we have

\[
\mathsf{Adv}_{\mathsf{AFS\text{-}KEM\text{-}BW}}^{\mathsf{RSPK\text{-}Bind}}(\mathcal{A}) \le (q_{\mathsf{G}'} + 1)2^{-\lambda} + p_{\eta_1}^{kn}.
\]

**QROM Analysis.** We proceed in two steps. First, after the adversary has output \(\mathsf{cpk}\), we reprogram \(\mathsf{G}'\) at the point \(\mathsf{seed}_e\) so that \(\mathsf{G}'(\mathsf{seed}_e)\) induces an independent fresh sample \((\widetilde{\mathbf{s}}_e, \widetilde{\mathbf{e}}_e) \xleftarrow{\$} \mathcal{B}_{\eta_1}^k \times \mathcal{B}_{\eta_1}^k\). By Lemma 5.8, applied with \(X = \{0, 1\}^\lambda\), we have \(\lvert X \rvert = 2^\lambda\). Hence, for any adversary making at most \(q_{\mathsf{G}'} + 1\) oracle queries, where the additional 1 accounts for the implicit \(\mathsf{G}'\) query induced by \(\mathsf{SKeyGen}(1^\lambda)\), the distinguishing advantage caused by this reprogramming is at most

\[
\frac{3}{2}\sqrt{(q_{\mathsf{G}'} + 1)2^{-\lambda}}.
\]

Next, we bound the success probability in the modified experiment. In this experiment, the value \((\widetilde{\mathbf{s}}_e, \widetilde{\mathbf{e}}_e) \xleftarrow{\$} \mathcal{B}_{\eta_1}^k \times \mathcal{B}_{\eta_1}^k\) is sampled independently of the adversary's already fixed target \(\mathbf{t}_c - \mathbf{t}_s^*\). By the same argument as above, for any fixed \(\mathbf{A}\) and any fixed target \(\mathbf{t}\), we have

\[
\Pr_{(\mathbf{s}_e, \mathbf{e}_e) \xleftarrow{\$} \mathcal{B}_{\eta_1}^k \times \mathcal{B}_{\eta_1}^k} [\mathbf{A}\mathbf{s}_e + \mathbf{e}_e = \mathbf{t} \bmod q] \le p_{\eta_1}^{kn}.
\]

Applying this bound to \(\mathbf{t} = \mathbf{t}_c - \mathbf{t}_s^*\), the adversary wins in the modified experiment with probability at most \(p_{\eta_1}^{kn}\). Combining the analysis above, we obtain

\[
\mathsf{Adv}_{\mathsf{AFS\text{-}KEM\text{-}BW}}^{\mathsf{RSPK\text{-}Bind}}(\mathcal{A}) \le p_{\eta_1}^{kn} + \frac{3}{2}\sqrt{(q_{\mathsf{G}'} + 1)2^{-\lambda}}.
\]

\(\square\)

<!-- PDF page 54 -->

**Theorem 7.7 (Key-Coll Security of AFS-KEM-BW in the ROM/QROM).** Suppose that \(\mathsf{H}\), \(\mathsf{G}\), and \(\mathsf{H}_{\mathsf{rej}}\) are modeled as random oracles. Let \(q_{\mathsf{H}}\), \(q_{\mathsf{G}}\), and \(q_{\mathsf{H}_{\mathsf{rej}}}\) be the number of queries made by the adversary to \(\mathsf{H}\), \(\mathsf{G}\), and \(\mathsf{H}_{\mathsf{rej}}\), respectively. For any PPT adversary \(\mathcal{A}\) in the ROM, we have

\[
\mathsf{Adv}_{\mathsf{AFS\text{-}KEM\text{-}BW}}^{\mathsf{Key\text{-}Coll}}(\mathcal{A}) \le \frac{q_{\mathsf{H}} + q_{\mathsf{H}_{\mathsf{rej}}} + 2}{2^\lambda}.
\]

For any QPT adversary \(\mathcal{A}\) making at most \(q_{\mathsf{H}}\), \(q_{\mathsf{G}}\), and \(q_{\mathsf{H}_{\mathsf{rej}}}\) quantum queries to \(\mathsf{H}\), \(\mathsf{G}\), and \(\mathsf{H}_{\mathsf{rej}}\), respectively, in the QROM, we have

\[
\mathsf{Adv}_{\mathsf{AFS\text{-}KEM\text{-}BW}}^{\mathsf{Key\text{-}Coll}}(\mathcal{A}) \le \frac{(q_{\mathsf{H}} + 1)^2 + (q_{\mathsf{H}_{\mathsf{rej}}} + 1)^2}{2^\lambda}.
\]

*Proof.* The proof of Theorem 7.7 is established by analyzing the adversary's advantage through a case-by-case discussion for \(g \in \{1, 2, 3\}\).

**Part** \(g = 1\): In this case, the experiment computes \((\mathsf{ct}', \mathsf{K}') \xleftarrow{\$} \mathsf{Encaps}_{\mathsf{AFS}}(\mathsf{cpk}')\) for a public key \(\mathsf{cpk}' \neq \mathsf{cpk}^*\) output by \(\mathcal{A}\). The adversary wins only if it subsequently outputs a ciphertext \(\mathsf{ct}^*\) such that \(\mathsf{Decaps}_{\mathsf{AFS}}(\mathsf{csk}^*, \mathsf{ct}^*) = \mathsf{K}'\). Note that the key returned by \(\mathsf{Decaps}_{\mathsf{AFS}}\) is derived either from the random oracle \(\mathsf{H}\) or from the implicit rejection oracle \(\mathsf{H}_{\mathsf{rej}}\). We bound the advantage of \(\mathcal{A}\) by considering the following two cases.

- **Case 1: A second-preimage event for \(\mathsf{H}\).** In this case, the key returned by \(\mathsf{Decaps}_{\mathsf{AFS}}(\mathsf{csk}^*, \mathsf{ct}^*)\) is derived from \(\mathsf{H}\). Since \(\mathsf{cpk}' \neq \mathsf{cpk}^*\) and the input to \(\mathsf{H}\) binds the combined public key, the \(\mathsf{H}\)-input used in this decapsulation is distinct from the one that generated \(\mathsf{K}'\) during \(\mathsf{Encaps}_{\mathsf{AFS}}(\mathsf{cpk}')\). Hence the adversary can win only if it finds a second preimage associated with \(\mathsf{cpk}^*\) whose output equals the target key \(\mathsf{K}'\). In the ROM, this event occurs with probability at most \((q_{\mathsf{H}} + 1)/2^\lambda\), where the additional +1 accounts for the internal \(\mathsf{H}\)-evaluation performed by the decapsulation algorithm in the experiment. In the QROM, by the standard quantum search bound [Zha19, Corollary 2], this probability is bounded by \((q_{\mathsf{H}} + 1)^2/2^\lambda\).
- **Case 2: A target-preimage event for \(\mathsf{H}_{\mathsf{rej}}\).** In this case, the key returned by \(\mathsf{Decaps}_{\mathsf{AFS}}(\mathsf{csk}^*, \mathsf{ct}^*)\) is derived from \(\mathsf{H}_{\mathsf{rej}}\). Therefore, the adversary can win only if it finds an input to \(\mathsf{H}_{\mathsf{rej}}\) whose output equals the target key \(\mathsf{K}'\). In the ROM, this event occurs with probability at most \((q_{\mathsf{H}_{\mathsf{rej}}} + 1)/2^\lambda\). In the QROM, by the standard quantum search bound, this probability is bounded by \((q_{\mathsf{H}_{\mathsf{rej}}} + 1)^2/2^\lambda\).

**Part** \(g = 2\): In this case, the experiment first computes \((\mathsf{K}^*, \mathsf{ct}^*) \xleftarrow{\$} \mathsf{Encaps}_{\mathsf{AFS}}(\mathsf{cpk}^*)\). The adversary then outputs a public key \(\mathsf{cpk}'\), and the experiment computes \((\mathsf{K}', \mathsf{ct}') \xleftarrow{\$} \mathsf{Encaps}_{\mathsf{AFS}}(\mathsf{cpk}')\). The adversary wins only if \(\mathsf{K}' = \mathsf{K}^*\). In this case, both keys are derived from the random oracle \(\mathsf{H}\). Since each encapsulation samples an independent \(m \xleftarrow{\$} \{0, 1\}^\lambda\), the two \(\mathsf{H}\)-inputs coincide only if \(\mathsf{cpk}' = \mathsf{cpk}^*\) and the same message is sampled, which occurs with probability at most \(2^{-\lambda}\).

Otherwise, the two \(\mathsf{H}\)-inputs are distinct. A win in this case yields a second-preimage event for \(\mathsf{H}\), since two distinct \(\mathsf{H}\)-inputs produce the same target key \(\mathsf{K}^*\). In the ROM, this event occurs with probability at most \((q_{\mathsf{H}} + 1)/2^\lambda\). In the QROM, by the standard quantum search bound, this probability is bounded by \((q_{\mathsf{H}} + 1)^2/2^\lambda\).

**Part** \(g = 3\): In this case, the experiment computes \((\mathsf{K}^*, \mathsf{ct}^*) \xleftarrow{\$} \mathsf{Encaps}_{\mathsf{AFS}}(\mathsf{cpk}^*)\). The adversary wins only if it outputs a ciphertext \(\mathsf{ct}' \neq \mathsf{ct}^*\) such that \(\mathsf{Decaps}_{\mathsf{AFS}}(\mathsf{csk}^*, \mathsf{ct}') = \mathsf{K}^*\). We bound the advantage of \(\mathcal{A}\) by considering the following three cases.

- **Case 1: Coincidence of the \(\mathsf{H}\)-inputs.** Suppose that the key returned by \(\mathsf{Decaps}_{\mathsf{AFS}}(\mathsf{csk}^*, \mathsf{ct}')\) is derived from \(\mathsf{H}\), and that the decapsulation procedure recovers the same message as in \((\mathsf{K}^*, \mathsf{ct}^*) \xleftarrow{\$} \mathsf{Encaps}_{\mathsf{AFS}}(\mathsf{cpk}^*)\). Since the re-encryption randomness is deterministically derived from \(\mathsf{G}\) using the same combined public key and message, the re-encryption check reconstructs the same ciphertext \(\mathsf{ct}^*\). Since the corresponding re-encryption check in \(\mathsf{Decaps}_{\mathsf{AFS}}(\mathsf{csk}^*, \mathsf{ct}')\) is valid in this case, we have \(\mathsf{ct}' = \mathsf{ct}^*\), contradicting the winning condition \(\mathsf{ct}' \neq \mathsf{ct}^*\). Hence this case cannot occur.
- **Case 2: A second-preimage event for \(\mathsf{H}\).** In this case, the key returned by \(\mathsf{Decaps}_{\mathsf{AFS}}(\mathsf{csk}^*, \mathsf{ct}')\) is derived from \(\mathsf{H}\), but the decapsulation procedure recovers a message different from the one used in \((\mathsf{K}^*, \mathsf{ct}^*) \xleftarrow{\$} \mathsf{Encaps}_{\mathsf{AFS}}(\mathsf{cpk}^*)\). Hence the corresponding \(\mathsf{H}\)-input is distinct from the one that generated \(\mathsf{K}^*\) in \(\mathsf{Encaps}_{\mathsf{AFS}}(\mathsf{cpk}^*)\). Therefore, the adversary can win only if it finds a second preimage for \(\mathsf{H}\) whose output equals the target key \(\mathsf{K}^*\). In the ROM, this event occurs with

<!-- PDF page 55 -->

probability at most \((q_{\mathsf{H}} + 1)/2^\lambda\), where the additional +1 accounts for the internal \(\mathsf{H}\)-evaluation performed by the decapsulation algorithm in the experiment. In the QROM, by the standard quantum search bound, this probability is bounded by \((q_{\mathsf{H}} + 1)^2/2^\lambda\).

- **Case 3: A target-preimage event for \(\mathsf{H}_{\mathsf{rej}}\).** In this case, the key returned by \(\mathsf{Decaps}_{\mathsf{AFS}}(\mathsf{csk}^*, \mathsf{ct}')\) is derived from \(\mathsf{H}_{\mathsf{rej}}\). Therefore, the adversary can win only if it finds an input to \(\mathsf{H}_{\mathsf{rej}}\) whose output equals the target key \(\mathsf{K}^*\). In the ROM, this event occurs with probability at most \((q_{\mathsf{H}_{\mathsf{rej}}} + 1)/2^\lambda\). In the QROM, by the standard quantum search bound, this probability is bounded by \((q_{\mathsf{H}_{\mathsf{rej}}} + 1)^2/2^\lambda\).

Finally, the total advantage of \(\mathcal{A}\) is bounded by

\[
\mathsf{Adv}_{\mathsf{AFS\text{-}KEM\text{-}BW}}^{\mathsf{Key\text{-}Coll}}(\mathcal{A}) = \max\{\mathsf{Adv}_{\mathcal{A}}^{g=1}, \mathsf{Adv}_{\mathcal{A}}^{g=2}, \mathsf{Adv}_{\mathcal{A}}^{g=3}\}
\]

\(\square\)

## 8 The post-eCK-PFS Security Model

The eCK-PFS variant [CF12] of the eCK model [LLM07] captures a strictly broader class of attack scenarios than the CK and CK<sup>+</sup> models [CK01,CK02,Kra05]. In this section, we define the post-eCK-PFS model, which extends the eCK-PFS framework [CF12,BCL<sup>+</sup>26] to the *post-specified peer* setting [CK02]. In contrast to the classical eCK-PFS framework, our model does not assume that the peer identity and the peer static public key of a session are fixed or known at the time of session activation. Instead, the peer identity and static public key may be learned as the protocol execution evolves.

### 8.1 Model syntax

The set \(U\) denotes the identities of honest participants in the system. Each identity \(S \in U\) is associated with a certified static KEM public key \(\mathsf{pk}_S\) and the corresponding private key \(\mathsf{sk}_S\), which form a static key pair \((\mathsf{pk}_S, \mathsf{sk}_S) \xleftarrow{\$} \mathsf{SKeyGen}(1^\lambda)\) generated during the setup phase. Each party may participate in multiple, possibly concurrent, instances of the protocol, each of which is referred to as a session. Each session is uniquely identified by a session identifier, \(\pi \in U \times \mathbb{N}\), represented as a pair \((U, n)\) that denotes the \(n\)-th local session of participant \(U\). Each session \(\pi\) maintains the following collection of session-specific information.

- \(\mathsf{actor} \in U\) denotes the party running the protocol instance.
- \(\mathsf{peer} \in U \cup \{*\}\) denotes the identity of the intended communication partner. The value \(*\) indicates that the peer is unknown and may be determined during protocol execution. This value is set upon receiving the peer's identity.
- \(\mathsf{role} \in \{\mathsf{Init}, \mathsf{Resp}\}\) denotes whether the initiator or the responder owns the session.
- \(\mathsf{key} \in (\mathcal{K} \cup \{\bot\})\) denotes the session key computed by the actor. It is initially set to \(\bot\) and updated upon session acceptance.
- \(\mathsf{tr}\) denotes the session transcript, consisting of a finite, time-ordered sequence of messages sent and received by the actor. Here, \(\mathsf{tr}[i]\) denotes the set of messages exchanged in the \((i + 1)\)-th round of the protocol execution. We let \(\mathsf{sent}\) and \(\mathsf{rec}\) denote the subsequences of messages sent and received by the actor, respectively.<sup>12</sup>
- \(\mathsf{eph}\)<sup>13</sup>denotes the set of ephemeral values associated with a session that may be leaked to the adversary.
- \(\mathsf{status}\) denotes the current state of a session, which is either running, accepted, or rejected.

<sup>12</sup> Note that rec is determined by the adversary via the send oracle defined later, whereas sent is generated according to the protocol specification.

<sup>13</sup> The precise contents of eph may vary across protocols and capture the specific ephemeral secret values that are allowed to be revealed to the adversary.

<!-- PDF page 56 -->

**Session Relations.** For a session identified by \(\pi\), we write \(\pi.X\) as shorthand for the value of the session variable \(X\). Two accepted sessions \(\pi\) and \(\pi'\) are said to be Match if \(\pi.\mathsf{role} \neq \pi'.\mathsf{role}\) and \(\pi.\mathsf{tr} = \pi'.\mathsf{tr}\). That is, two matching sessions have opposite roles and identical message transcripts.

We next introduce two auxiliary notions that capture partial agreement between sessions based on the first three protocol messages. A session \(\pi\) is said to be a FirstMatch session of \(\pi'\) if \(\pi.\mathsf{role} \neq \pi'.\mathsf{role}\) and \(\pi.\mathsf{tr}[i] = \pi'.\mathsf{tr}[i]\) for all \(i \in \{0, 1\}\). A session \(\pi\) is said to be a PartialMatch session of \(\pi'\) if \(\pi.\mathsf{role} \neq \pi'.\mathsf{role}\) and the two sessions agree on all KEM-related messages exchanged during the first three rounds of the protocol. Formally, for every \(i \in \{0, 1, 2\}\), the KEM-related components (i.e., the KEM public key and ciphertext) of \(\pi.\mathsf{tr}[i]\) and \(\pi'.\mathsf{tr}[i]\) are identical.

### 8.2 Adversarial Capabilities

Following [CF12, BCL<sup>+</sup>26], we consider a (quantum) polynomial-time adversary with full control over the communication network. In particular, the adversary may arbitrarily intercept, modify, inject, delay, or drop messages. Consequently, all communication between protocol participants is mediated by the adversary, and even two honest parties can establish a session only via adversarially controlled message delivery.

To formalize the adversary's ability in a game-based security experiment, the adversary is given a set of oracles defined as follows. The first two queries, NewSession and Send, model the adversary's complete control over the communication network. The queries RevealSK, RevealEph, and Corrupt capture the adversary's ability to compromise participants and obtain secret information. Finally, the Test query models the adversary's challenge of distinguishing a real session key from a random one.

- \(\mathsf{NewSession}(U, V, \mathsf{role})\): Creates a new session \(\pi\) with owner \(\pi.\mathsf{actor} \leftarrow U\), intended peer \(\pi.\mathsf{peer} \leftarrow V\), and role \(\pi.\mathsf{Role} \leftarrow \mathsf{role}\). The peer identity may be unspecified, in which case \(V = *\).
- \(\mathsf{Send}(\pi, m)\): Sends a message \(m\) to session \(\pi\). If the session \(\pi\) has not been created via NewSession, the query returns \(\bot\). Otherwise, the Send oracle executes the protocol on behalf of \(\pi.\mathsf{actor}\) which receives \(m\), updates the session state accordingly, and returns the response message and the updated session status \(\pi.\mathsf{status}\).
- \(\mathsf{RevealSK}(\pi)\): If the session has not accepted (i.e., \(\pi.\mathsf{status} \neq \mathsf{accepted}\)), the query returns \(\bot\). Otherwise, it reveals the session key \(\pi.\mathsf{key}\) to the adversary.
- \(\mathsf{RevealEph}(\pi)\): If \(\pi.\mathsf{status} \in \{\mathsf{accepted}, \mathsf{rejected}\}\), the query returns \(\bot\), reflecting the assumption that all ephemeral secret information is securely erased upon completion of the protocol.<sup>14</sup> Otherwise, the query reveals the ephemeral secret state \(\pi.\mathsf{eph}\) to the adversary.
- \(\mathsf{Corrupt}(U)\): Reveals the static secret key \(\mathsf{sk}_U\) of party \(U\). The time at which party \(U\) is corrupted is recorded.
- \(\mathsf{Test}(\pi)\): This query may be issued at most once. A session queried by Test is called a test session and is denoted by \(\pi^{\mathsf{Test}}\). If \(\pi\) has not accepted (i.e., \(\pi.\mathsf{status} \neq \mathsf{accepted}\)), the query returns \(\bot\). Otherwise, the Test oracle has a uniformly random bit \(b\), which is fixed throughout the game. If \(b = 0\), it returns the real session key \(\pi.\mathsf{key}\). If \(b = 1\), it samples a uniformly random key \(\mathsf{key} \xleftarrow{\$} \mathcal{K}\) and returns \(\mathsf{key}\).

### 8.3 Match Soundness, Key Secrecy Security, and Freshness Predicates

**Match Soundness.** Match soundness is defined via a security game in which the adversary faces no restrictions on its queries, and wins if it produces either (i) two matching completed sessions that derived different session keys, or (ii) three distinct completed sessions sharing the same message transcript.

**Key Secrecy Security.** To define key secrecy security, we consider an indistinguishability game in which the adversary attempts to distinguish a real session key from a uniformly random key, given access to the oracle queries defined above. To prevent trivial wins, the adversary's capabilities must be restricted, and such restrictions may vary across different protocols. Following [BCL<sup>+</sup>26], we abstract

<sup>14</sup> We assume that all randomness used by the protocol is securely erased upon completion of the protocol, regardless of whether the session accepts or rejects.

<!-- PDF page 57 -->

these restrictions by a freshness predicate \(\mathsf{F}\), which takes as input the adversary's query transcript and outputs true or false. For example, a simple freshness predicate \(\mathsf{F}\) requires that the adversary has not issued any RevealSK query to the tested session \(\pi_{\mathsf{test}}\) or to any matching session of \(\pi_{\mathsf{test}}\). Formally, \(\mathsf{F}\) outputs true if this condition holds, and false otherwise. We now give a formal definition of F-Key Secrecy (F-KS) security. In the F-key secrecy game, the tested session is required to satisfy the freshness predicate \(\mathsf{F}\).

**Definition 8.1 (F-KS Security).** Let \(\varPi\) be a key-exchange protocol among a set of parties \(\mathcal{U}\), and let \(\mathsf{F}\) be a freshness predicate defined over the adversary's query transcript. For any polynomial-time adversary \(\mathcal{A}\), consider the experiment \(G_{\varPi, \mathcal{A}}^{\mathsf{F\text{-}KS}}\) defined as follows:

1. **Setup.** The challenger generates all static key pairs \((\mathsf{pk}_U, \mathsf{sk}_U)\) for all identities \(U \in \mathcal{U}\) and samples a uniformly random bit \(b\) (which will be used to answer Test queries). The public keys are provided to \(\mathcal{A}\).
2. **Query.** The adversary has access to the oracles NewSession, Send, RevealSK, RevealEph, Corrupt, and Test.
3. **Stop.** At some point, \(\mathcal{A}\) halts and outputs a guess \(b'\) for \(b\).
4. **Finalize.** The adversary wins the game if the tested session \(\pi_{\mathsf{test}}\) satisfies the predicate \(\mathsf{F}\) and \(b' = b\). Otherwise, the adversary loses the game, and the game \(G_{\varPi, \mathcal{A}}^{\mathsf{F\text{-}KS}}\) outputs a random bit.

We say \(\varPi\) satisfies F-KS security if, for all PPT adversaries \(\mathcal{A}\) the advantage \(\mathrm{Adv}_{\varPi}^{\mathsf{F\text{-}KS}}(\mathcal{A})\) is negligible in the security parameter \(\lambda\):

\[
\mathrm{Adv}_{\varPi}^{\mathsf{F\text{-}KS}}(\mathcal{A}) = \left\lvert \Pr\left[\mathsf{G}_{\varPi}^{\mathsf{F\text{-}KS}}(\mathcal{A}) \Rightarrow 1\right] - \frac{1}{2} \right\rvert.
\]

**Notation for Freshness Predicates** Following [BCL<sup>+</sup>26], we introduce auxiliary notation to simplify the formalization of the freshness predicates for our protocols pUAKE and pMAKE in later sections. All predicates defined in this subsection are Boolean-valued and are evaluated with respect to the adversary's query transcript.

Let \(\pi.\mathsf{Init}\) (resp. \(\pi.\mathsf{Resp}\)) denote the initiator (responder) party of session \(\pi\). More formally, \(\pi.\mathsf{Init}\) (resp. \(\pi.\mathsf{Resp}\)) denotes the party \(\pi.\mathsf{actor}\) if \(\pi.\mathsf{role} = \mathsf{Init}\) (resp. \(\pi.\mathsf{role} = \mathsf{Resp}\)), and \(\pi.\mathsf{peer}\) otherwise. For a tested session \(\pi^{\mathsf{Test}}\) and \(\mathsf{X} \in \mathsf{A}, \mathsf{P}, \mathsf{I}, \mathsf{R}\), Let \(\mathsf{party}(\mathsf{X})\) denote the parties \(\pi^{\mathsf{Test}}.\mathsf{actor}\), \(\pi^{\mathsf{Test}}.\mathsf{peer}\), \(\pi^{\mathsf{Test}}.\mathsf{Init}\), and \(\pi^{\mathsf{Test}}.\mathsf{Resp}\), respectively. For \(\mathsf{Y} \in \{\mathsf{Match}, \mathsf{FirstMatch}, \mathsf{PartialMatch}\}\), we write \(\mathsf{Set}(\mathsf{Y})\) for the set of sessions that stand in relation \(\mathsf{Y}\) to the test session \(\pi^{\mathsf{Test}}\). Using these notations, we define the following freshness predicates:

- \(\mathsf{Y}\) is true if and only if \(\mathsf{Set}(\mathsf{Y})\) is non-empty.
- CorX is true if and only if party \(X\) has been corrupted, that is, if the adversary has issued a \(\mathsf{Corrupt}(X)\) query.
- CorXbeforeT (resp. CorXafterT) is true if and only if party \(X\) is corrupted before (resp. after) the test session \(\pi^{\mathsf{Test}}\) accepts.
- AisInit is true if and only if the role of party \(\mathsf{party}(\mathsf{A})\) is Init.
- AisResp is true if and only if the role of party \(\mathsf{party}(\mathsf{A})\) is Resp.
- SkT is true if and only if the adversary has issued a \(\mathsf{RevealSK}(\pi^{\mathsf{Test}})\) query.
- SkM is true if and only if there exists a session \(s \in \mathsf{Set}(\mathsf{Match})\) such that the adversary has issued a \(\mathsf{RevealSK}(s)\) query.
- EphT is true if and only if the adversary has issued a \(\mathsf{RevealEph}(\pi^{\mathsf{Test}})\) query.
- EphY is true if and only if there exists a session \(s \in \mathsf{Set}(Y)\) such that the adversary has issued a \(\mathsf{RevealEph}(s)\) query.

### 8.4 Explicit Authentication

The Explicit Authentication property captures the requirement that whenever a session \(\pi\) accepts and its intended peer is not corrupted, there exists a unique honest matching session for \(\pi\). Note that if \(\pi\)

<!-- PDF page 58 -->

sends the final message of the exchange, then even if the intended peer is not corrupted, this does not guarantee that the final message sent by \(\pi\) is actually received by an honest matching session.

Following [BCL<sup>+</sup>26], we consider two variants of this notion, namely *Init-explicit authentication* and *Resp-explicit authentication*, which are defined based on the notion of malicious acceptance.

**Definition 8.2 (\(Z\)-Malicious Acceptance).** Let \(Z \in \{\mathsf{Init}, \mathsf{Resp}\}\). For a session \(\pi\), we define the predicate \(\mathsf{MalAcc}_Z\) to be true if and only if all of the following conditions hold:

1. \(\pi.\mathsf{role} = Z\) and \(\pi.\mathsf{status} = \mathsf{accepted}\);
2. \(\mathsf{Corrupt}(\pi.\mathsf{peer})\) was not queried before \(\pi\) accepts;
3. there does not exist an honest session \(\pi'\) with \(\pi'.\mathsf{actor} = \pi.\mathsf{peer}\) such that
    - if sessions with role \(Z\) send the final message of the protocol, then \(\pi\) and \(\pi'\) share the same message transcript except possibly for the final message sent by \(\pi\) and received by \(\pi'\), and
    - otherwise, \(\pi\) and \(\pi'\) share the same message transcript and \(\pi'\) is completed. Note that in this case, the sessions are matching.

**Definition 8.3 (\(X\)-Explicit Authentication).** Let \(X \in \{\mathsf{Init}, \mathsf{Resp}\}\), and let \(\overline{X}\) denote the unique role in \(\{\mathsf{Init}, \mathsf{Resp}\}\) such that \(\overline{X} \neq X\). Let \(\varPi\) be a key-exchange protocol among a set of parties \(\mathcal{U}\). For any probabilistic polynomial-time adversary \(\mathcal{A}\), consider the experiment \(G_{\varPi, \mathcal{A}}^{X\text{-}\mathsf{EA}}\) defined as follows:

1. **Setup.** The challenger generates all static key pairs \((\mathsf{pk}_U, \mathsf{sk}_U)\) for all identities \(U \in \mathcal{U}\) and provides the public keys to \(\mathcal{A}\).
2. **Query.** The adversary has access to the oracles NewSession, Send, RevealSK, RevealEph, and Corrupt.
3. **Stop.** At some point, \(\mathcal{A}\) halts and outputs a session \(\pi\).
4. **Finalize.** The adversary wins the experiment if \(\mathsf{MalAcc}_{\overline{X}}(\pi) = \mathsf{true}\).

We say \(\varPi\) satisfies \(X\)-explicit authentication if for all polynomial time adversaries \(\mathcal{A}\), the probability of the adversary winning the experiment is negligible in the security parameter \(\lambda\):

\[
\mathrm{Adv}_{\varPi}^{X\text{-}\mathsf{EA}}(\mathcal{A}) = \Pr\left[\mathsf{G}_{\varPi}^{X\text{-}\mathsf{EA}}(\mathcal{A}) \Rightarrow 1\right].
\]

## 9 Authenticated Key Exchanges based on AFS-KEMs

In this section, we formalize and analyze our mutually authenticated protocol pMAKE (Fig. 18) and unilaterally authenticated protocol pUAKE (Fig. 7). Both protocols are constructed from AFS-KEM schemes that satisfy IND-ECPA, IND-SCCA and IND-LCK-SCCA security, and are analyzed in the post-eCK-PFS model. Moreover, we require that AFS-KEM satisfies perfect ExtractPK-correctness and ephemeral-key-generation equivalence. In particular, we show that both protocols achieve match soundness, key secrecy, and explicit authentication. We focus primarily on the security of pMAKE here, while the full analysis of pUAKE is deferred to Section 10.

**Post-id Setting and Certification Authority.** Both AKE protocols are analyzed in the post-id setting, where parties neither possess each other's static public keys nor know the peer identity before protocol execution. We further assume that all party identities are unique and that a public certification authority (CA)<sup>15</sup> binds identities to their corresponding static public keys. Formally, the CA is modeled as a trusted verification predicate \(\mathsf{CA}_{\mathsf{Verf}}(\mathsf{id}, \mathsf{pk}) \in \{0, 1\}\), which outputs 1 if and only if \(\mathsf{pk}\) is the certified static public key of \(\mathsf{id}\).

### 9.1 The pMAKE Protocol and Freshness Predicate \(\mathsf{F}_{\mathsf{pMAKE}}\).

The pMAKE protocol is a four-round authenticated key exchange protocol that provides mutual authentication in the post-id setting. It is constructed from two invocations of AFS-KEM and a pseudorandom function PRF. The protocol flow is depicted in Fig. 18 and proceeds as follows.

<sup>15</sup> Such a certification authority can be instantiated via standard mechanisms, including public-key infrastructures (PKI), certificate validation, or trusted public directories.

<!-- PDF page 59 -->

**Fig. 18.** The pMAKE protocol.

> **[Figure description]** Two-party protocol diagram, Initiator (left column) and Responder (right column), four messages drawn as blue arrows between them. Header left: INITIATOR \((\mathsf{pk}_A, \mathsf{sk}_A, \mathsf{id}_A)\); header right: RESPONDER \((\mathsf{pk}_B, \mathsf{sk}_B, \mathsf{id}_B)\).
>
> Initiator, step block 1:
>
> 1. \(\mathsf{seed}_A \xleftarrow{\$} \{0,1\}^\lambda\)
> 2. \((\mathsf{pk}_e^A, \mathsf{sk}_e^A) \leftarrow \mathsf{EKeyGen}(\mathsf{pk}_A, \mathsf{seed}_A)\)
> 3. \((\mathsf{cpk}_A, \mathsf{csk}_A) \leftarrow \mathsf{CombK}(\mathsf{pk}_A, \mathsf{sk}_A, \mathsf{pk}_e^A, \mathsf{sk}_e^A)\)
>
> Message 1 (Initiator \(\to\) Responder): \(\mathsf{cpk}_A\)
>
> Responder, step block 1:
>
> 1. \(\mathsf{seed}_B \xleftarrow{\$} \{0,1\}^\lambda\)
> 2. \((\mathsf{pk}_e^B, \mathsf{sk}_e^B) \leftarrow \mathsf{EKeyGen}(\mathsf{pk}_B, \mathsf{seed}_B)\)
> 3. \((\mathsf{cpk}_B, \mathsf{csk}_B) \leftarrow \mathsf{CombK}(\mathsf{pk}_B, \mathsf{sk}_B, \mathsf{pk}_e^B, \mathsf{sk}_e^B)\)
> 4. \((\mathsf{ct}_A, \mathsf{K}_A) \xleftarrow{\$} \mathsf{Encaps}_{\mathsf{AFS}}(\mathsf{cpk}_A)\)
>
> Message 2 (Responder \(\to\) Initiator): \((\mathsf{cpk}_B, \mathsf{ct}_A)\)
>
> Initiator, step block 2:
>
> 1. \(\mathsf{K}_A' \leftarrow \mathsf{Decaps}_{\mathsf{AFS}}(\mathsf{csk}_A, \mathsf{ct}_A)\)
> 2. **if** \(\mathsf{K}_A' = \bot\) : **abort**
> 3. \((\mathsf{ct}_B, \mathsf{K}_B) \xleftarrow{\$} \mathsf{Encaps}_{\mathsf{AFS}}(\mathsf{cpk}_B)\)
> 4. \((\mathsf{K}_{\mathsf{SESSION}}, \mathsf{K}_{\mathsf{ENC}}^A, \mathsf{K}_{\mathsf{ENC}}^B) \leftarrow \mathsf{PRF}(\mathsf{K}_A', \mathsf{K}_B)\)
> 5. \(\mathsf{c}_{\mathsf{seed}}^A \leftarrow \mathsf{K}_{\mathsf{ENC}}^A \oplus \mathsf{seed}_A\)
>
> Message 3 (Initiator \(\to\) Responder): \((\mathsf{id}_A, \mathsf{ct}_B, \mathsf{c}_{\mathsf{seed}}^A)\)
>
> Responder, step block 2:
>
> 1. \(\mathsf{K}_B' \leftarrow \mathsf{Decaps}_{\mathsf{AFS}}(\mathsf{csk}_B, \mathsf{ct}_B)\)
> 2. **if** \(\mathsf{K}_B' = \bot\) : **abort**
> 3. \((\mathsf{K}_{\mathsf{SESSION}}, \mathsf{K}_{\mathsf{ENC}}^A, \mathsf{K}_{\mathsf{ENC}}^B) \leftarrow \mathsf{PRF}(\mathsf{K}_A, \mathsf{K}_B')\)
> 4. \(\mathsf{seed}_A' \leftarrow \mathsf{K}_{\mathsf{ENC}}^A \oplus \mathsf{c}_{\mathsf{seed}}^A\)
> 5. \((\mathsf{pk}_e^{A'}, \mathsf{sk}_e^{A'}) \leftarrow \mathsf{EKeyGen}_{\mathsf{c}}(\mathsf{cpk}_A, \mathsf{seed}_A')\)
> 6. \(\mathsf{pk}_A' \leftarrow \mathsf{ExtractPK}(\mathsf{cpk}_A, \mathsf{pk}_e^{A'})\)
> 7. **if** \(\mathsf{CA}_{\mathsf{Verf}}(\mathsf{id}_A, \mathsf{pk}_A') \neq 1\) : **abort**
> 8. \(\mathsf{c}_{\mathsf{seed}}^B \leftarrow \mathsf{K}_{\mathsf{ENC}}^B \oplus \mathsf{seed}_B\)
> 9. **accept** \(\mathsf{K}_{\mathsf{SESSION}}\)
>
> Message 4 (Responder \(\to\) Initiator): \((\mathsf{id}_B, \mathsf{c}_{\mathsf{seed}}^B)\)
>
> Initiator, step block 3:
>
> 1. \(\mathsf{seed}_B' \leftarrow \mathsf{K}_{\mathsf{ENC}}^B \oplus \mathsf{c}_{\mathsf{seed}}^B\)
> 2. \((\mathsf{pk}_e^{B'}, \mathsf{sk}_e^{B'}) \leftarrow \mathsf{EKeyGen}_{\mathsf{c}}(\mathsf{cpk}_B, \mathsf{seed}_B')\)
> 3. \(\mathsf{pk}_B' \leftarrow \mathsf{ExtractPK}(\mathsf{cpk}_B, \mathsf{pk}_e^{B'})\)
> 4. **if** \(\mathsf{CA}_{\mathsf{Verf}}(\mathsf{id}_B, \mathsf{pk}_B') \neq 1\) : **abort**
> 5. **accept** \(\mathsf{K}_{\mathsf{SESSION}}\)

- *Long-term key generation and registration.* Before any protocol execution, each party \(U\) runs the static key-generation algorithm of the underlying AFS-KEM, \((\mathsf{pk}_U, \mathsf{sk}_U) \leftarrow \mathsf{SKeyGen}(1^\lambda)\), to obtain a long-term key pair. The public key \(\mathsf{pk}_U\) is registered together with the identity \(\mathsf{id}_U\) at the certification authority. The certification authority maintains the binding between identities and certified long-term public keys and provides the verification predicate \(\mathsf{CA}_{\mathsf{Verf}}(\mathsf{id}, \mathsf{pk})\). For an honestly registered party \(U\), it holds that \(\mathsf{CA}_{\mathsf{Verf}}(\mathsf{id}_U, \mathsf{pk}_U) = 1\).

    During protocol execution, a party need not know the peer's long-term public key in advance. Instead, the peer's claimed identity is verified only after a candidate long-term public key has been extracted from the received composite public key.
- *Round 1 (Initiator \(\to\) Responder).* The initiator \(A\) samples a fresh random value \(\mathsf{seed}_A\) and derives a corresponding ephemeral key pair \((\mathsf{pk}_e^A, \mathsf{sk}_e^A)\) using \(\mathsf{EKeyGen}(\mathsf{pk}_A, \mathsf{seed}_A)\). It then combines the long-term and ephemeral keys via \(\mathsf{CombK}\) to obtain a composite key pair \((\mathsf{cpk}_A, \mathsf{csk}_A)\), and sends \(\mathsf{cpk}_A\) to the responder \(B\).
- *Round 2 (Responder \(\to\) Initiator).* Upon receiving \(\mathsf{cpk}_A\), the responder \(B\) samples a fresh random value \(\mathsf{seed}_B\) and derives a corresponding ephemeral key pair \((\mathsf{pk}_e^B, \mathsf{sk}_e^B)\) using \(\mathsf{EKeyGen}(\mathsf{pk}_B, \mathsf{seed}_B)\). It then combines the long-term and ephemeral keys via \(\mathsf{CombK}\) to obtain \((\mathsf{cpk}_B, \mathsf{csk}_B)\). The responder encapsulates to \(\mathsf{cpk}_A\) using AFS-KEM to obtain \((\mathsf{ct}_A, \mathsf{K}_A)\), and sends \((\mathsf{cpk}_B, \mathsf{ct}_A)\) to the initiator.
- *Round 3 (Initiator \(\to\) Responder).* Upon receiving \((\mathsf{cpk}_B, \mathsf{ct}_A)\), the initiator decapsulates \(\mathsf{ct}_A\) using \(\mathsf{csk}_A\) to obtain \(\mathsf{K}_A'\). If decapsulation fails, the initiator aborts. Otherwise, it encapsulates to \(\mathsf{cpk}_B\) using AFS-KEM to obtain \((\mathsf{ct}_B, \mathsf{K}_B)\). It then derives the session key \(\mathsf{K}_{\mathsf{SESSION}}\) together with two seed-protection keys \(\mathsf{K}_{\mathsf{ENC}}^A\) and \(\mathsf{K}_{\mathsf{ENC}}^B\) by computing \((\mathsf{K}_{\mathsf{SESSION}}, \mathsf{K}_{\mathsf{ENC}}^A, \mathsf{K}_{\mathsf{ENC}}^B) \leftarrow \mathsf{PRF}(\mathsf{K}_A', \mathsf{K}_B)\). The initiator protects \(\mathsf{seed}_A\) as \(\mathsf{c}_{\mathsf{seed}}^A = \mathsf{K}_{\mathsf{ENC}}^A \oplus \mathsf{seed}_A\), and sends \((\mathsf{id}_A, \mathsf{ct}_B, \mathsf{c}_{\mathsf{seed}}^A)\) to the responder.
- *Round 4 (Responder \(\to\) Initiator).* Upon receiving \((\mathsf{id}_A, \mathsf{ct}_B, \mathsf{c}_{\mathsf{seed}}^A)\), the responder decapsulates \(\mathsf{ct}_B\) using \(\mathsf{csk}_B\) to obtain \(\mathsf{K}_B'\). If decapsulation fails, the responder aborts. Otherwise, it derives \((\mathsf{K}_{\mathsf{SESSION}}, \mathsf{K}_{\mathsf{ENC}}^A, \mathsf{K}_{\mathsf{ENC}}^B) \leftarrow \mathsf{PRF}(\mathsf{K}_A, \mathsf{K}_B')\). The responder recovers \(\mathsf{seed}_A'\) as \(\mathsf{seed}_A' = \mathsf{K}_{\mathsf{ENC}}^A \oplus \mathsf{c}_{\mathsf{seed}}^A\), reconstructs \(\mathsf{pk}_e^{A'}\) via \(\mathsf{EKeyGen}_{\mathsf{c}}(\mathsf{cpk}_A, \mathsf{seed}_A')\), and extracts \(\mathsf{pk}_A'\) using \(\mathsf{ExtractPK}(\mathsf{cpk}_A, \mathsf{pk}_e^{A'})\). It then verifies the binding between \(\mathsf{id}_A\) and \(\mathsf{pk}_A'\) using the certification authority. If the verification fails, the responder aborts. Otherwise, it protects \(\mathsf{seed}_B\) as \(\mathsf{c}_{\mathsf{seed}}^B = \mathsf{K}_{\mathsf{ENC}}^B \oplus \mathsf{seed}_B\), accepts \(\mathsf{K}_{\mathsf{SESSION}}\), and sends \((\mathsf{id}_B, \mathsf{c}_{\mathsf{seed}}^B)\) to the initiator.

<!-- PDF page 60 -->

Upon receiving \((\mathsf{id}_B, \mathsf{c}^B_{\mathsf{seed}})\), the initiator recovers \(\mathsf{seed}'_B\) as \(\mathsf{seed}'_B = \mathsf{K}^B_{\mathsf{ENC}} \oplus \mathsf{c}^B_{\mathsf{seed}}\), reconstructs \(\mathsf{pk}_e^{B'}\) via \(\mathsf{EKeyGen}_{\mathsf{c}}(\mathsf{cpk}_B, \mathsf{seed}'_B)\), and extracts \(\mathsf{pk}'_B\) using \(\mathsf{ExtractPK}(\mathsf{cpk}_B, \mathsf{pk}_e^{B'})\). It then verifies the binding between \(\mathsf{id}_B\) and \(\mathsf{pk}'_B\) using the certification authority. If the verification succeeds, the initiator accepts \(\mathsf{K}_{\mathsf{SESSION}}\); otherwise, it aborts.

**Leakage through RevealEph.** Our analysis of the pMAKE protocol incorporates a RevealEph query to capture ephemeral-state leakage. In particular, the security model considers leakage only to ephemeral secrets that can be precomputed offline. For an initiator session, the query reveals the randomness \(\mathsf{seed}_A\) used in EKeyGen, which uniquely determines the ephemeral secret key \(\mathsf{sk}_e^A\). Analogously, for a responder session, the query reveals the randomness \(\mathsf{seed}_B\) used in EKeyGen and hence the corresponding ephemeral secret key \(\mathsf{sk}_e^B\). We assume the randomness used for encapsulation is securely erased after computation.

*Remark 9.1 (Precomputation and State Leakage).* In many existing KEM-based AKE protocols in the pre-specified-peer setting, the peer's long-term public key is known before session activation. Hence, an implementation may be tempted to precompute encapsulation outputs offline, e.g., \((\mathsf{ct}_A, \mathsf{K}_A) \leftarrow \mathsf{Encaps}(\mathsf{pk}_A)\), and store \(\mathsf{K}_A\) for later use in an actual protocol execution, thereby reducing online computation. This implementation practice should be avoided: storing the precomputed key \(\mathsf{K}_A\) for later use effectively turns it into local ephemeral state that may be exposed by RevealEph. If this state is leaked, an adversary may use it to complete a session while impersonating the intended peer, leading to a KCI-style state-leakage attack.

Our construction avoids this pitfall by tying the key computation to a fresh, session-specific cpk. Since cpk is generated during the protocol execution and is unavailable before session activation, the encapsulation output cannot be precomputed offline. Thus, the encapsulated key is bound to the current session, ruling out KCI-style attacks based on the leakage of retained precomputed keys.

This protection can be further strengthened by deriving the ephemeral secret key from a session-specific auxiliary string aux, e.g., \(\mathsf{sk}_e \leftarrow H(\mathsf{seed}_e, \mathsf{aux})\), where aux may include the current transcript prefix, role labels, nonces, and timestamps. In this case, the corresponding ephemeral public key and combined public key are also bound to aux and therefore cannot be precomputed before the current session context is fixed. Moreover, after recovering \(\mathsf{seed}_e\), the peer can recompute \(\mathsf{sk}_e\) using the same aux and verify that the received cpk is consistent with the session-bound ephemeral key material. Hence, any accepted cpk is tied to the current session context rather than to retained precomputed state.

This peer-verifiable protection is not directly compatible with the NAXOS-style technique used in eCK-secure AKE protocols [LLM07, FSXY12, FSXY13]. In NAXOS-style KEM-based constructions [FSXY12, FSXY13], the KEM encapsulation randomness is derived by mixing ephemeral secret values with the party's long-term secret key. Although a public session-specific string aux could also be included in such a derivation, the resulting binding is only locally enforced by the sender. Since the peer does not know the sender's long-term secret key or the ephemeral secret values entering the derivation, it cannot recompute the derived randomness from the aux. Consequently, the peer cannot verify that the received ciphertext was honestly generated using the current session context.

### 9.2 Key Secrecy

Key secrecy with perfect forward secrecy is achieved for both pMAKE and pUAKE in the ROM and QROM, where the PRG and PRF are modeled as (quantum-accessible) random oracles. The analysis mainly relies on the IND-ECPA, IND-SCCA, and IND-LCK-SCCA security of AFS-KEM, together with its Key-Coll, SPK-Bind, and RSPK-Bind security.

We next define the freshness predicate \(\mathsf{F}_{\mathsf{pMAKE}}\) for pMAKE and prove that pMAKE achieves \(\mathsf{F}_{\mathsf{pMAKE}}\)-key secrecy in Theorem 9.3. The corresponding freshness predicate \(\mathsf{F}_{\mathsf{pUAKE}}\) and the analysis for pUAKE are deferred to Section 10 (Definition 10.1, Theorems 10.2, 10.6).

**PartialMatch.** As defined in Sec. 8.1, two sessions \(\pi\) and \(\pi'\) are said to be PartialMatch if they agree on the KEM-related components of the first three protocol messages. Concretely, in the pMAKE protocol, sessions \(\pi\) and \(\pi'\) are PartialMatch if \((\pi.\mathsf{cpk}_A, \pi.\mathsf{cpk}_B, \pi.\mathsf{ct}_A, \pi.\mathsf{ct}_B) = (\pi'.\mathsf{cpk}_A, \pi'.\mathsf{cpk}_B, \pi'.\mathsf{ct}_A, \pi'.\mathsf{ct}_B)\), where \(\pi.X\) denotes the value \(X\) in session \(\pi\).

<!-- PDF page 61 -->

**Definition 9.2 (Freshness Predicate for** pMAKE**).** Using the notation from Sec. 8.3, we define the freshness predicate \(\mathsf{F}_{\mathsf{pMAKE}}\) as a disjunction of the cases \(\mathsf{FM}_1, \ldots, \mathsf{FM}_6\), each capturing an admissible pattern of adversarial capabilities. In the subsequent security analysis, for the cases \(\mathsf{FM}_1\)–\(\mathsf{FM}_4\), we show that the adversary's advantage in winning the key-secrecy game is negligible. The cases \(\mathsf{FM}_5\) and \(\mathsf{FM}_6\) are handled by showing that these events occur only with negligible probability.

Specifically, the analyses of cases \(\mathsf{FM}_1\)–\(\mathsf{FM}_4\) denote the scenarios where a PartialMatch session of \(\pi^{\mathsf{Test}}\) exists, and as long as at least one of the secret materials \((\mathsf{sk}_A, \mathsf{sk}_B, \mathsf{seed}_A, \mathsf{seed}_B)\) in the tested session \(\pi^{\mathsf{Test}}\) and its PartialMatch session is not revealed to the adversary, the session key remains secure. The analyses of cases \(\mathsf{FM}_5\) and \(\mathsf{FM}_6\) indicate that if the adversary does not corrupt the peer of \(\pi^{\mathsf{Test}}\) before \(\pi^{\mathsf{Test}}\) accepts, then a PartialMatch session of \(\pi^{\mathsf{Test}}\) must exist.

\[
\begin{aligned}
\mathsf{FM}_1 &\triangleq \overline{\mathsf{CorA}} \;\wedge\; \mathsf{PartialMatch} \;\wedge\; \overline{\mathsf{SkT}} \;\wedge\; \overline{\mathsf{SkM}}, \\
\mathsf{FM}_2 &\triangleq \overline{\mathsf{CorP}} \;\wedge\; \mathsf{PartialMatch} \;\wedge\; \overline{\mathsf{SkT}} \;\wedge\; \overline{\mathsf{SkM}}, \\
\mathsf{FM}_3 &\triangleq \overline{\mathsf{EphT}} \;\wedge\; \mathsf{PartialMatch} \;\wedge\; \overline{\mathsf{SkT}} \;\wedge\; \overline{\mathsf{SkM}}, \\
\mathsf{FM}_4 &\triangleq \overline{\mathsf{EphPartialMatch}} \;\wedge\; \mathsf{PartialMatch} \;\wedge\; \overline{\mathsf{SkT}} \;\wedge\; \overline{\mathsf{SkM}}, \\
\mathsf{FM}_5 &\triangleq \mathsf{CorPafterT} \;\wedge\; \overline{\mathsf{PartialMatch}} \;\wedge\; \overline{\mathsf{SkT}} \;\wedge\; \overline{\mathsf{SkM}}, \\
\mathsf{FM}_6 &\triangleq \overline{\mathsf{CorP}} \;\wedge\; \overline{\mathsf{PartialMatch}} \;\wedge\; \overline{\mathsf{SkT}} \;\wedge\; \overline{\mathsf{SkM}}.
\end{aligned}
\]

We define

\[
\mathsf{F}_{\mathsf{pMAKE}} \triangleq \bigvee_{i=1}^{6} \mathsf{FM}_i \,.
\]

**Theorem 9.3 (\(\mathsf{F}_{\mathsf{pMAKE}}\)-Key Secrecy of** pMAKE **in the ROM and QROM).** Let there be at most \(N\) parties and at most \(S\) sessions activated in the \(\mathsf{F}_{\mathsf{pMAKE}}\)-KS game. Suppose that the underlying AFS-KEM is \(\delta\)-correct, satisfies \(\gamma\)-spreadness, and satisfies perfect ExtractPK-correctness and ephemeral-key-generation equivalence. We model the PRF as a random oracle \(\mathsf{G}\), to which the adversary makes at most \(q_{\mathsf{G}}\) queries. Then, for any PPT adversary \(\mathcal{A}\) attacking the \(\mathsf{F}_{\mathsf{pMAKE}}\)-KS security of pMAKE, there exist PPT adversaries \(\mathcal{B}_1, \mathcal{B}_2, \mathcal{B}_3, \mathcal{C}, \mathcal{D}, \mathcal{F}\), and \(\mathcal{Z}\), constructed below and running in time comparable to that of \(\mathcal{A}\), such that

\[
\begin{aligned}
\mathsf{Adv}_{\mathsf{pMAKE}}^{\mathsf{F}_{\mathsf{pMAKE}}\text{-KS}}(\mathcal{A}) \le{} & \frac{N^2}{2^{k_1}} + \frac{S^2}{2^{k_2}} + \frac{S^2}{2^{\gamma}} \\
& + NS \left( \begin{aligned}
& 4\,\mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{IND\text{-}LCK\text{-}SCCA}}(\mathcal{B}_3) + 2(S+1)\,\mathsf{Adv}_{\mathsf{PRF}}^{\mathsf{dual\text{-}PRF}}(\mathcal{Z}) \\
& \quad + 4(2NS+1)\,\mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{RSPK\text{-}Bind}}(\mathcal{D}) \\
& \quad + S \left( \begin{aligned}
& 4\,\mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{IND\text{-}SCCA}}(\mathcal{B}_1) + 8\,\mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{IND\text{-}ECPA}}(\mathcal{B}_2) \\
& \quad + 8(S+1)\,\mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{Key\text{-}Coll}}(\mathcal{F}) + \frac{4q_{\mathsf{G}}}{\lvert\mathcal{K}\rvert} + 16\delta \\
& \quad + (8N^2 + 29N + 20)\,\mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{SPK\text{-}Bind}}(\mathcal{C})
\end{aligned} \right)
\end{aligned} \right) .
\end{aligned}
\]

If we model PRF as a quantum-accessible random oracle \(\mathsf{G}\), to which the adversary makes at most \(q_{\mathsf{G}}\) quantum queries, then, for any QPT adversary \(\mathcal{A}\) attacking the \(\mathsf{F}_{\mathsf{pMAKE}}\)-KS security of pMAKE, there exist QPT adversaries \(\mathcal{B}_1, \mathcal{B}_2, \mathcal{B}_3, \mathcal{C}, \mathcal{D}, \mathcal{F}\), and \(\mathcal{Z}\), running in time comparable to that of \(\mathcal{A}\), such that

\[
\begin{aligned}
\mathsf{Adv}_{\mathsf{pMAKE}}^{\mathsf{F}_{\mathsf{pMAKE}}\text{-KS}}(\mathcal{A}) \le{} & \frac{N^2}{2^{k_1}} + \frac{S^2}{2^{k_2}} + \frac{S^2}{2^{\gamma}} \\
& + NS \left( \begin{aligned}
& 4\,\mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{IND\text{-}LCK\text{-}SCCA}}(\mathcal{B}_3) + 2(S+1)\,\mathsf{Adv}_{\mathsf{PRF}}^{\mathsf{dual\text{-}PRF}}(\mathcal{Z}) + 4\,\mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{RSPK\text{-}Bind}}(\mathcal{D}) \\
& \quad + S \left( \begin{aligned}
& 4\,\mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{IND\text{-}SCCA}}(\mathcal{B}_1) + 8(S+1)\,\mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{Key\text{-}Coll}}(\mathcal{F}) \\
& \quad + (5N+4)\,\mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{SPK\text{-}Bind}}(\mathcal{C}) + 16\delta
\end{aligned} \right)
\end{aligned} \right) \\
& + 4NS^2 \left( 2\sqrt{(q_{\mathsf{G}}+1)\left(2\,\mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{IND\text{-}ECPA}}(\mathcal{B}_2) + \frac{4q_{\mathsf{G}}}{\lvert\mathcal{K}\rvert} + \beta\right)} + \beta \right),
\end{aligned}
\]

where \(\beta = N \cdot \mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{RSPK\text{-}Bind}}(\mathcal{D}) + (N+1)(N+2) \cdot \mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{SPK\text{-}Bind}}(\mathcal{C})\). Here \(k_1\) and \(k_2\) are the min-entropy bounds on the honest static and combined public keys of AFS-KEM, respectively. Furthermore, \(\lvert\mathcal{K}\rvert\) denotes the cardinality of the AFS-KEM encapsulated key space.

<!-- PDF page 62 -->

*Proof sketch.* The full proof is given in Section 11.1. We present only a proof sketch here. We assume that all honest users hold distinct static public keys, that all honest sessions derive distinct combined public keys cpk, including \(\mathsf{cpk}_A\) and \(\mathsf{cpk}_B\), and that AFS-KEM is perfectly correct. These assumptions follow from the high min-entropy of the static public keys and the combined public keys, together with the \(\delta\)-correctness of AFS-KEM. Under these assumptions, a session cannot have more than one PartialMatch or Match session.

According to the definition of \(\mathsf{F}_{\mathsf{pMAKE}}\) (Definition 9.2), we analyze the six disjoint freshness cases \(\mathsf{FM}_1\)–\(\mathsf{FM}_6\). Let \(\pi\) denote the tested session, and let \(\pi'\) denote its unique PartialMatch session, if it exists. By symmetry of the protocol, we assume without loss of generality that \(\pi.\mathsf{role} = \mathsf{Resp}\). The case \(\pi.\mathsf{role} = \mathsf{Init}\) follows by a similar argument.

**Analysis for Cases \(\mathsf{FM}_1\) and \(\mathsf{FM}_2\) in the standard model.** The analyses of Cases \(\mathsf{FM}_1\) and \(\mathsf{FM}_2\) are similar. We therefore focus on Case \(\mathsf{FM}_2\). Accordingly, we consider the setting where \(\pi.\mathsf{role} = \mathsf{Resp}\) and \(\pi.\mathsf{peer} = P^*\) is uncorrupted. First, by the SPK-Bind security of AFS-KEM (Definition 6.5), we have \(\pi'.\mathsf{actor} = P^*\) and if \(\pi'\) accepts, then \(\pi'\) must be the unique Match session of \(\pi\). At a high level, cpk provides a binding to both its static public key \(\mathsf{pk}_s\) and its ephemeral seed \(\mathsf{seed}_e\). Any attempt by the adversary to change the identity id (hence the corresponding static public key) or \(c_{\mathsf{seed}}\) (which changes the recovered \(\mathsf{seed}_e\) since the OTP encryption is deterministic under a fixed key) will make the cpk verification fail. Then we guess the sessions \(\pi\) and \(\pi'\), as well as the peer identity \(\pi.\mathsf{peer}\), denoted by \(P^*\), which succeeds with probability \(1/(NS^2)\). We then rely on the IND-SCCA security of AFS-KEM to replace the KEM key \(\mathsf{K}_A\) in sessions \(\pi\) and \(\pi'\) with a uniformly random value, provided that the adversary does not know the static secret key \(\mathsf{sk}_{P^*}\). Notably, the decapsulation oracle is used to simulate all other sessions \(\hat{\pi} \notin \{\pi, \pi'\}\) with \(\hat{\pi}.\mathsf{actor} = P^*\), without knowing \(\mathsf{sk}_{P^*}\). Next, by the security of the PRF, we replace \(\mathsf{K}_{\mathsf{SESSION}}\), \(\mathsf{K}^A_{\mathsf{ENC}}\), and \(\mathsf{K}^B_{\mathsf{ENC}}\) in sessions \(\pi\) and \(\pi'\) with independent uniformly random keys. Therefore, now at most one accepted session derives the same session key as \(\pi\), namely the matching session, while any other accepted session derives an independent session key. By the definition of \(\mathsf{FM}_2\), the session key of the matching session of \(\pi\) cannot be revealed to the adversary. Thus, the adversary's advantage in this case is negligible.

**Analysis for Cases \(\mathsf{FM}_3\) and \(\mathsf{FM}_4\) in the ROM.** In these two cases, we model the PRF as a random oracle \(G\). The analyses of Cases \(\mathsf{FM}_3\) and \(\mathsf{FM}_4\) are similar, so we focus on Case \(\mathsf{FM}_4\) here. That is, we consider the setting where the \(\mathsf{seed}_A\) in \(\pi'\) is not leaked to the adversary and \(\pi.\mathsf{role} = \mathsf{Resp}\). We first guess the sessions \(\pi\) and \(\pi'\), as well as the identity of \(\pi'.\mathsf{actor}\), which succeeds with probability \(1/(NS^2)\). First, by the key-collision security of AFS-KEM (Definition 6.7), except with negligible probability there exists no other honestly generated session \(\hat{\pi} \notin \{\pi, \pi'\}\) that derives the same KEM key \(\mathsf{K}_A^{\mathsf{Test}}\), where \(\mathsf{K}_A^{\mathsf{Test}}\) denotes the value of \(\mathsf{K}_A\) in \(\pi\) and \(\pi'\). We then replace \(\mathsf{K}_{\mathsf{SESSION}}\), \(\mathsf{K}^A_{\mathsf{ENC}}\), and \(\mathsf{K}^B_{\mathsf{ENC}}\) in sessions \(\pi\) and \(\pi'\) with the same uniformly random values. We define the event \(\mathsf{QUERY}\) as the adversary querying \(\mathsf{G}\) with input \((\mathsf{K}_A^{\mathsf{Test}}, \cdot)\). Conditioned on \(\neg\mathsf{QUERY}\), this replacement is indistinguishable to the adversary. Then, the SPK-Bind security of AFS-KEM implies that at most one accepted session derives the same session key as \(\pi\), namely the matching session, whose key is unrevealed by definition. Consequently, the adversary's advantage in this case is negligible.

It therefore suffices to bound the probability of the event \(\mathsf{QUERY}\). Since the OTP key \(\mathsf{K}^A_{\mathsf{ENC}}\) is uniform from the adversary's view, perfect secrecy of the OTP allows us to replace \(c^A_{\mathsf{seed}}\) in \(\pi'\) with an OTP encryption of an independent random seed. Then, by the IND-ECPA security of AFS-KEM, we replace the KEM key \(\mathsf{K}_A^{\mathsf{Test}}\) in \(\pi\) and \(\pi'\) with a uniformly random value. After these hybrids, the value \(\mathsf{K}_A^{\mathsf{Test}}\) is uniformly random and independent of the adversary's view, and hence \(\Pr[\mathsf{QUERY}]\) is negligible.

**Analysis for Cases \(\mathsf{FM}_3\) and \(\mathsf{FM}_4\) in the QROM.** We lift the ROM argument for Cases \(\mathsf{FM}_3\),\(\mathsf{FM}_4\) to the QROM using the semi-classical oracle technique of [AHU19].

**Analysis for Cases \(\mathsf{FM}_5\) and \(\mathsf{FM}_6\) in the standard model.** Since the arguments for Cases \(\mathsf{FM}_5\) and \(\mathsf{FM}_6\) are analogous, we focus on Case \(\mathsf{FM}_6\). We show that the event \(\mathsf{FM}_6\) occurs only with negligible probability. We first guess the tested session \(\pi\) and its peer identity \(\pi.\mathsf{peer}\), denoted by \(P^*\), which succeeds with probability \(1/(NS)\). Based on the IND-LCK-SCCA security of AFS-KEM, we can replace the KEM key \(\mathsf{K}_A\) in session \(\pi\) and in the (unique, if exists) session \(\overline{\pi}\) satisfying \(\pi.\mathsf{cpk}_A = \overline{\pi}.\mathsf{cpk}_A\) and \(\pi.\mathsf{ct}_A = \overline{\pi}.\mathsf{ct}_A\) with the same uniformly random value. The reduction proceeds as follows. It receives a challenge public key \(\mathsf{pk}_s\), which is embedded as \(\mathsf{pk}_{P^*}\). When session \(\pi\) receives \(\mathsf{cpk}_A\), the reduction

<!-- PDF page 63 -->

forwards it to its challenger and obtains a challenge ciphertext ct together with a key \(K_b\), which are then embedded as \(\mathsf{K}_A = K_b\) and \(\mathsf{ct}_A = \mathsf{ct}\) in \(\pi\) and \(\overline{\pi}\) (if exists). All other sessions with actor \(P^*\) are simulated using the decapsulation oracle.

Notably, if such a session \(\overline{\pi}\) exists and \(\overline{\pi}\) is not the PartialMatch session of \(\pi\), then by the key-collision security of AFS-KEM we have \(\pi.\mathsf{K}_B \neq \overline{\pi}.\mathsf{K}_B\). We then replace \(\mathsf{K}_{\mathsf{SESSION}}\), \(\mathsf{K}^A_{\mathsf{ENC}}\), and \(\mathsf{K}^B_{\mathsf{ENC}}\) in session \(\pi\) and in its PartialMatch session (if exists) with the same uniformly random values, while assigning an independent uniformly random key to the session \(\overline{\pi}\) (if exists) that is not the PartialMatch session of \(\pi\). Since only the PartialMatch session shares the same encryption keys as \(\pi\), if such a PartialMatch session does not exist, then these encryption keys are never used in any other session. Therefore, the seed \(\mathsf{seed} = \mathsf{K}_{\mathsf{ENC}} \oplus \mathsf{c}_{\mathsf{seed}}\) recovered by \(\pi\) is uniformly random from the adversary's view by the perfect secrecy of the OTP. We can then rely on the RSPK-Bind security of the underlying AFS-KEM scheme (Definition 6.6) to show that right now the session \(\pi\) accepts only with negligible probability, Consequently, Case \(\mathsf{FM}_6\) can occur only with negligible probability.

### 9.3 Match Soundness.

Match soundness holds for both pUAKE and pMAKE. The first condition follows directly from the correctness of AFS-KEM. For the second condition, the min-entropy of the combined public key ensures that two distinct sessions derive the same composite public key cpk only with negligible probability. Moreover, the \(\gamma\)-spreadness property of AFS-KEM ensures that two distinct sessions that receive valid cpk (resp. \(\mathsf{cpk}_A\), \(\mathsf{cpk}_B\)) from their peer produce the same encapsulation ciphertext only with negligible probability.

### 9.4 Explicit Authentication.

Init-explicit authentication is achieved by both pMAKE and pUAKE, while pMAKE additionally provides Resp-explicit authentication. The arguments establishing explicit authentication for pMAKE closely follow the analysis of Cases \(\mathsf{FM}_5\) and \(\mathsf{FM}_6\). The only difference lies in the final step, where we further show that if a session \(\pi\) accepts, then the unique existing PartialMatch session must satisfy all requirements of the explicit-authentication property. For example, to prove Init-explicit authentication for pMAKE, consider any responder session \(\pi\) that accepts and whose peer has not been corrupted before \(\pi\) accepts. In the final step, we show that the PartialMatch session of \(\pi\) must additionally have the same third-round message as \(\pi\). The formal analyses of Explicit Authentication are deferred to Section 11.3 for pMAKE and Section 10.4 for pUAKE.

## 10 Full Security Analysis for pUAKE

### 10.1 The pUAKE Protocol and Freshness Predicate \(\mathsf{F}_{\mathsf{pUAKE}}\).

The pUAKE protocol is a three-round authenticated key exchange protocol that provides initiator-only authentication in the post-id setting. It is constructed from a single AFS-KEM and a pseudorandom generator (PRG). The protocol flow is depicted in Fig. 7 and proceeds as follows.

- *Long-term key generation and registration.* Before any protocol execution, each party \(U\) runs the static key-generation algorithm of the underlying AFS-KEM, \((\mathsf{pk}_U, \mathsf{sk}_U) \leftarrow \mathsf{SKeyGen}(1^\lambda)\), to obtain a long-term key pair. The public key \(\mathsf{pk}_U\) is registered together with the identity \(\mathsf{id}_U\) at the certification authority. The certification authority maintains the binding between identities and certified long-term public keys and provides the verification predicate \(\mathsf{CA}_{\mathsf{Verf}}(\mathsf{id}, \mathsf{pk})\). For an honestly registered party \(U\), it holds that \(\mathsf{CA}_{\mathsf{Verf}}(\mathsf{id}_U, \mathsf{pk}_U) = 1\).
- *Round 1 (Initiator \(\to\) Responder).* The initiator \(A\) samples a fresh random value \(\mathsf{seed}_A\) and derives a corresponding ephemeral key pair \((\mathsf{pk}_e^A, \mathsf{sk}_e^A)\) using EKeyGen. It then combines the long-term and ephemeral keys via CombK to obtain a composite key pair \((\mathsf{cpk}_A, \mathsf{csk}_A)\), and sends \(\mathsf{cpk}_A\) to the responder \(B\).
- *Round 2 (Responder \(\to\) Initiator).* Upon receiving \(\mathsf{cpk}_A\), the responder encapsulates using the AFS-KEM to obtain \((\mathsf{ct}_A, \mathsf{K}_A)\) and sends \(\mathsf{ct}_A\) to the initiator. The initiator decapsulates \(\mathsf{ct}_A\) using \(\mathsf{csk}_A\) to obtain \(\mathsf{K}'_A\) and derives the session key \(\mathsf{K}_{\mathsf{SESSION}}\) together with an encryption key \(\mathsf{K}^A_{\mathsf{ENC}}\) via a PRG. The initiator \(A\) then accepts the session key \(\mathsf{K}_{\mathsf{SESSION}}\).

<!-- PDF page 64 -->

- *Round 3 (Initiator \(\to\) Responder).* The initiator encrypts \(\mathsf{seed}_A\) under \(\mathsf{K}^A_{\mathsf{ENC}}\) by computing \(\mathsf{c}^A_{\mathsf{seed}} = \mathsf{K}^A_{\mathsf{ENC}} \oplus \mathsf{seed}_A\), and sends \((\mathsf{id}_A, \mathsf{c}^A_{\mathsf{seed}})\) to the responder. The responder recovers \(\mathsf{seed}'_A = \mathsf{K}^A_{\mathsf{ENC}} \oplus \mathsf{c}^A_{\mathsf{seed}}\) and reconstructs \(\mathsf{pk}_e^{A'}\) via \(\mathsf{EKeyGen}_{\mathsf{c}}\). It then extracts \(\mathsf{pk}'_A\) using ExtractPK and verifies the binding between \(\mathsf{id}_A\) and \(\mathsf{pk}'_A\) using the certification authority (CA). If the verification succeeds, the responder accepts the session key \(\mathsf{K}_{\mathsf{SESSION}}\).

*Leakage through* RevealEph*.* Our analysis of the pUAKE protocol accounts for an RevealEph query that may reveal the following information. For an initiator session, the query reveals the randomness \(\mathsf{seed}_A\) used in EKeyGen, which implies knowledge of the ephemeral secret key \(\mathsf{sk}_e^A\). For a responder session, no information is revealed. In particular, we assume that the randomness used for encapsulation is securely erased immediately after its computation.

**Definition 10.1 (Freshness Predicate for** pUAKE**).** Using the notion in Sec. 8.3, we define the freshness predicate \(F_{\mathsf{pUAKE}}\) as the following five cases, each corresponding to an admissible adversarial capability pattern. All pairs of cases are disjoint by construction. In the subsequent security analysis, the case \(\mathsf{FU}_5\) will be handled by showing that the event \(\mathsf{FU}_5\) occurs with negligible probability, whereas for \(\mathsf{FU}_1\)–\(\mathsf{FU}_4\) we show that the adversary's advantage in winning the key secrecy game is negligible.

\[
\begin{aligned}
\mathsf{FU}_1 &\triangleq \mathsf{AisInit} \wedge \overline{\mathsf{CorI}} \wedge \mathsf{FirstMatch} \wedge \overline{\mathsf{SkT}} \wedge \overline{\mathsf{SkM}}, \\
\mathsf{FU}_2 &\triangleq \mathsf{AisResp} \wedge \overline{\mathsf{CorI}} \wedge \overline{\mathsf{SkT}} \wedge \overline{\mathsf{SkM}}, \\
\mathsf{FU}_3 &\triangleq \mathsf{AisInit} \wedge \mathsf{CorI} \wedge \overline{\mathsf{EphT}} \wedge \mathsf{FirstMatch} \wedge \overline{\mathsf{SkT}} \wedge \overline{\mathsf{SkM}}, \\
\mathsf{FU}_4 &\triangleq \mathsf{AisResp} \wedge \mathsf{CorI} \wedge \mathsf{FirstMatch} \wedge \overline{\mathsf{EphFirstMatch}} \wedge \overline{\mathsf{SkT}} \wedge \overline{\mathsf{SkM}}, \\
\mathsf{FU}_5 &\triangleq \mathsf{AisResp} \wedge \mathsf{CorIafterT} \wedge \overline{\mathsf{FirstMatch}} \wedge \overline{\mathsf{SkT}} \wedge \overline{\mathsf{SkM}}.
\end{aligned}
\]

We define

\[
\mathsf{F}_{\mathsf{pUAKE}} \triangleq \bigvee_{i=1}^{5} \mathsf{FU}_i .
\]

### 10.2 Key Secrecy of the pUAKE protocols

**Theorem 10.2 (\(\mathsf{F}_{\mathsf{pUAKE}}\)-Key Secrecy of** pUAKE **in the ROM).** Let there be at most \(N\) parties and at most \(S\) sessions activated in the \(\mathsf{F}_{\mathsf{pUAKE}}\)-KS game. Suppose that the underlying AFS-KEM is \(\delta\)-correct, satisfies \(\gamma\)-spreadness, and satisfies perfect ExtractPK-correctness and ephemeral-key-generation equivalence. We model the PRG as a random oracle \(\mathsf{G}\), to which the adversary makes at most \(q_{\mathsf{G}}\) queries. Then, for any PPT adversary \(\mathcal{A}\) against the \(\mathsf{F}_{\mathsf{pUAKE}}\)-KS security of pUAKE, there exist PPT adversaries \(\mathcal{B}_1, \mathcal{B}_2, \mathcal{B}_3, \mathcal{C}, \mathcal{D}, \mathcal{F}\), and \(\mathcal{Z}\), constructed below and running in time comparable to that of \(\mathcal{A}\), such that

\[
\begin{aligned}
\mathsf{Adv}_{\mathsf{pUAKE}}^{\mathsf{F}_{\mathsf{pUAKE}}\text{-KS}}(\mathcal{A}) \le{} & \frac{N^2}{2^{k_1}} + \frac{S^2}{2^{k_2}} + \frac{S^2}{2^{\gamma}} \\
& + NS \left( \begin{aligned}
& 4\,\mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{IND\text{-}LCK\text{-}SCCA}}(\mathcal{B}_2) + \mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{RSPK\text{-}Bind}}(\mathcal{D}) + 2\,\mathsf{Adv}_{\mathsf{PRG}}^{\mathsf{IND\text{-}PRG}}(\mathcal{Z}) \\
& \quad + S \left( \begin{aligned}
& 2\,\mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{IND\text{-}SCCA}}(\mathcal{B}_1) + 4\,\mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{IND\text{-}ECPA}}(\mathcal{B}_3) \\
& \quad + 4S\,\mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{Key\text{-}Coll}}(\mathcal{F}) + 4(N+1)\,\mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{SPK\text{-}Bind}}(\mathcal{C}) \\
& \quad + \mathsf{Adv}_{\mathsf{PRG}}^{\mathsf{IND\text{-}PRG}}(\mathcal{Z}) + \frac{2q_{\mathsf{G}}}{\lvert\mathcal{K}\rvert} + 5\delta
\end{aligned} \right)
\end{aligned} \right) .
\end{aligned}
\]

where \(k_1\) and \(k_2\) are min-entropy bounds on honest static and combined public keys of AFS-KEM, respectively, and \(\lvert\mathcal{K}\rvert\) is the cardinality of the AFS-KEM encapsulated key space.

*Proof.* First, we assume that all honest initiators have distinct long-term public keys, and that all honest initiator sessions compute distinct \(\mathsf{cpk}_A\). Moreover, we assume that every responder session that receives an honest \(\mathsf{cpk}_A\) from some honest initiator session, computes a distinct \(\mathsf{ct}_A\). Since the min-entropy of the public key \(\mathsf{pk}_A\) is at least \(k_1\), the honestly combined public key \(\mathsf{cpk}_A\) has min-entropy at least \(k_2\), and the ciphertexts of AFS-KEM satisfy \(\gamma\)-spreadness, this will add \(\frac{N^2}{2^{k_1}} + \frac{S^2}{2^{k_2}} + \frac{S^2}{2^{\gamma}}\) to the

<!-- PDF page 65 -->

final bound. Under these assumptions, it is impossible for a session to have more than one FirstMatch or Match session.

We assume that the tested session satisfies the \(\mathsf{F}_{\mathsf{pUAKE}}\) throughout the experiment, as otherwise the adversary loses the indistinguishability game. To bound \(\mathsf{Adv}_{\mathsf{pUAKE}}^{\mathsf{F}_{\mathsf{pUAKE}}\text{-}\mathsf{KS}}(\mathcal{A})\), we partition the event that the adversary wins into five cases according to the definition \(\mathsf{F}_{\mathsf{pUAKE}} = \bigvee_{i=1}^{5} \mathsf{FU}_i\) (Definition 10.1), which yields

\[
\mathrm{Adv}_{\mathsf{pUAKE}}^{\mathsf{F}_{\mathsf{pUAKE}}\text{-}\mathsf{KS}}(\mathcal{A}) \le \sum_{i=1}^{5} \mathrm{Adv}_{\mathsf{pUAKE}}^{\mathsf{FU}_i\text{-}\mathsf{KS}} .
\]

We now give security reductions for each subcase \(\mathsf{Adv}_{\mathsf{pUAKE}}^{\mathsf{FU}_i\text{-}\mathsf{KS}}(\mathcal{A})\) with \(i \in \{1, 2, 3, 4, 5\}\), where throughout we assume that the tested session satisfies \(\mathsf{FU}_i\). Otherwise the adversary trivially loses the corresponding indistinguishability game. The corresponding reductions are stated in Lemmas 10.3, 10.4, and 10.5. For readability, we defer the proofs of these lemmas to Subsection 10.3.

**Lemma 10.3.** With the notations and assumptions of the proof of Theorem 10.2, there exist adversaries \(\mathcal{B}_1\), \(\mathcal{C}\), and \(\mathcal{Z}\), running in time comparable to that of \(\mathcal{A}\), such that

\[
\mathsf{Adv}_{\mathsf{pUAKE}}^{\mathsf{FU}_1\text{-}\mathsf{KS}}(\mathcal{A}) \le NS^2 \left( 2\,\mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{IND\text{-}SCCA}}(\mathcal{B}_1) + (N+1) \cdot \mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{SPK\text{-}Bind}}(\mathcal{C}) + \mathsf{Adv}_{\mathsf{PRG}}^{\mathsf{IND\text{-}PRG}}(\mathcal{Z}) + \delta \right)
\]

**Lemma 10.4.** With the notations and assumptions of the proof of Theorem 10.2, there exist adversaries \(\mathcal{B}_2\), \(\mathcal{C}\), \(\mathcal{D}\), and \(\mathcal{Z}\), running in time comparable to that of \(\mathcal{A}\), such that

\[
\begin{aligned}
\mathsf{Adv}_{\mathsf{pUAKE}}^{\mathsf{FU}_2\text{-}\mathsf{KS}}(\mathcal{A}) &\le NS \left( 2\,\mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{IND\text{-}LCK\text{-}SCCA}}(\mathcal{B}_2) + (N+1)S \cdot \mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{SPK\text{-}Bind}}(\mathcal{C}) + \mathsf{Adv}_{\mathsf{PRG}}^{\mathsf{IND\text{-}PRG}}(\mathcal{Z}) + S\delta \right) \\
\mathsf{Adv}_{\mathsf{pUAKE}}^{\mathsf{FU}_5\text{-}\mathsf{KS}}(\mathcal{A}) &\le NS \left( 2\,\mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{IND\text{-}LCK\text{-}SCCA}}(\mathcal{B}_2) + \mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{RSPK\text{-}Bind}}(\mathcal{D}) + \mathsf{Adv}_{\mathsf{PRG}}^{\mathsf{IND\text{-}PRG}}(\mathcal{Z}) + S\delta \right)
\end{aligned}
\]

**Lemma 10.5.** With the notations and assumptions of the proof of Theorem 10.2, and with PRG modeled as a random oracle \(\mathsf{G}\) to which the adversary makes at most \(q_{\mathsf{G}}\) queries, there exist adversaries \(\mathcal{B}_3\), \(\mathcal{C}\), and \(\mathcal{F}\), running in time comparable to that of \(\mathcal{A}\), such that

\[
\begin{aligned}
\mathsf{Adv}_{\mathsf{pUAKE}}^{\mathsf{FU}_3\text{-}\mathsf{KS}}(\mathcal{A}) &\le NS^2 \left( 2\,\mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{IND\text{-}ECPA}}(\mathcal{B}_3) + \frac{q_{\mathsf{G}}}{\lvert\mathcal{K}\rvert} + \delta \right) \\
&\quad + NS^2 \left( 2S \cdot \mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{Key\text{-}Coll}}(\mathcal{F}) + (N+1) \cdot \mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{SPK\text{-}Bind}}(\mathcal{C}) \right) . \\
\mathsf{Adv}_{\mathsf{pUAKE}}^{\mathsf{FU}_4\text{-}\mathsf{KS}}(\mathcal{A}) &\le NS^2 \left( 2\,\mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{IND\text{-}ECPA}}(\mathcal{B}_3) + \frac{q_{\mathsf{G}}}{\lvert\mathcal{K}\rvert} + \delta \right) \\
&\quad + NS^2 \left( 2S \cdot \mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{Key\text{-}Coll}}(\mathcal{F}) + (N+1) \cdot \mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{SPK\text{-}Bind}}(\mathcal{C}) \right) .
\end{aligned}
\]

Combining all the above lemmas completes the proof. \(\square\)

**Theorem 10.6 (\(\mathsf{F}_{\mathsf{pUAKE}}\)-Key Secrecy of** pUAKE **in the QROM).** Let there be at most \(N\) parties and at most \(S\) sessions activated in the \(\mathsf{F}_{\mathsf{pUAKE}}\)-KS game. Suppose that the underlying AFS-KEM is \(\delta\)-correct, satisfies \(\gamma\)-spreadness, and satisfies perfect ExtractPK-correctness and ephemeral-key-generation equivalence. We model the PRG as a quantum-accessible random oracle \(\mathsf{G}\), to which the adversary makes at most \(q_{\mathsf{G}}\) (quantum) queries. Then, for any QPT adversary \(\mathcal{A}\) attacking the \(\mathsf{F}_{\mathsf{pUAKE}}\)-KS security of pUAKE, there exist QPT adversaries \(\mathcal{B}_1, \mathcal{B}_2, \mathcal{B}_3, \mathcal{C}, \mathcal{D}, \mathcal{F}\), and \(\mathcal{Z}\), constructed below and running in time comparable to that of \(\mathcal{A}\), such that

\[
\begin{aligned}
\mathsf{Adv}_{\mathsf{pUAKE}}^{\mathsf{F}_{\mathsf{pUAKE}}\text{-}\mathsf{KS}}(\mathcal{A}) \le{} & \frac{N^2}{2^{k_1}} + \frac{S^2}{2^{k_2}} + \frac{S^2}{2^{\gamma}} \\
& + NS \left( \begin{aligned}
& 4\,\mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{IND\text{-}LCK\text{-}SCCA}}(\mathcal{B}_2) + \mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{RSPK\text{-}Bind}}(\mathcal{D}) + 2\,\mathsf{Adv}_{\mathsf{PRG}}^{\mathsf{IND\text{-}PRG}}(\mathcal{Z}) \\
& \quad + S \left( \begin{aligned}
& 2\,\mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{IND\text{-}SCCA}}(\mathcal{B}_1) + \mathsf{Adv}_{\mathsf{PRG}}^{\mathsf{IND\text{-}PRG}}(\mathcal{Z}) + 5\delta \\
& \quad + 4S\,\mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{Key\text{-}Coll}}(\mathcal{F}) + 4(N+1)\,\mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{SPK\text{-}Bind}}(\mathcal{C}) \\
& \quad + 4\sqrt{(q_{\mathsf{G}}+1)\left(2\,\mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{IND\text{-}ECPA}}(\mathcal{B}_3) + \frac{4q_{\mathsf{G}}}{\lvert\mathcal{K}\rvert}\right)}
\end{aligned} \right)
\end{aligned} \right) .
\end{aligned}
\]

<!-- PDF page 66 -->

where \(k_1\) and \(k_2\) are the min-entropy bounds on the honest static and combined public keys of AFS-KEM, respectively. Furthermore, \(\lvert\mathcal{K}\rvert\) denotes the cardinality of the AFS-KEM encapsulated key space.

*Proof.* This proof follows the same argument as that of Theorem 10.2, except for Lemma 10.5. Lemma 10.5 is the only lemma that relies on the random oracle model, while all other cases are analyzed in the standard model. Below, we extend Lemma 10.5 to the QROM setting. For readability, the proof of Lemma 10.7 is deferred to Subsection 10.3.

**Lemma 10.7 (QROM counterpart of Lemma 10.5).** With the notations and assumptions of the proof of Theorem 10.6, and with PRG modeled as a quantum-accessible random oracle \(\mathsf{G}\) to which the adversary makes at most \(q_{\mathsf{G}}\) (quantum) queries, there exist QPT adversaries \(\mathcal{B}_3\), \(\mathcal{C}\), and \(\mathcal{D}\), running in time comparable to that of \(\mathcal{A}\), such that

\[
\begin{aligned}
\mathsf{Adv}_{\mathsf{pUAKE}}^{\mathsf{FU}_3\text{-}\mathsf{KS}}(\mathcal{A}) &\le NS^2 \left( 2\sqrt{(q_{\mathsf{G}}+1)\left(2\,\mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{IND\text{-}ECPA}}(\mathcal{B}_3) + \frac{4q_{\mathsf{G}}}{\lvert\mathcal{K}\rvert}\right)} + \beta \right), \\
\mathsf{Adv}_{\mathsf{pUAKE}}^{\mathsf{FU}_4\text{-}\mathsf{KS}}(\mathcal{A}) &\le NS^2 \left( 2\sqrt{(q_{\mathsf{G}}+1)\left(2\,\mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{IND\text{-}ECPA}}(\mathcal{B}_3) + \frac{4q_{\mathsf{G}}}{\lvert\mathcal{K}\rvert}\right)} + \beta \right),
\end{aligned}
\]

where \(\beta = 2S \cdot \mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{Key\text{-}Coll}}(\mathcal{F}) + (N+1) \cdot \mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{SPK\text{-}Bind}}(\mathcal{C}) + \delta\).

Combining all the above analyses completes the proof. \(\square\)

### 10.3 Full Analysis for Lemmas 10.3, 10.4, 10.5, and 10.7

**Lemma 10.3.** With the notations and assumptions of the proof of Theorem 10.2, there exist adversaries \(\mathcal{B}_1\), \(\mathcal{C}\), and \(\mathcal{Z}\), running in time comparable to that of \(\mathcal{A}\), such that

\[
\mathsf{Adv}_{\mathsf{pUAKE}}^{\mathsf{FU}_1\text{-}\mathsf{KS}}(\mathcal{A}) \le NS^2 \left( 2\,\mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{IND\text{-}SCCA}}(\mathcal{B}_1) + (N+1) \cdot \mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{SPK\text{-}Bind}}(\mathcal{C}) + \mathsf{Adv}_{\mathsf{PRG}}^{\mathsf{IND\text{-}PRG}}(\mathcal{Z}) + \delta \right)
\]

*Proof.* We assume that the tested session satisfies \(\mathsf{FU}_1\), otherwise the adversary trivially loses the game.

**Game \(G_0\).** This game corresponds to the original game for \(\mathsf{Adv}_{\mathsf{pUAKE}}^{\mathsf{FU}_1\text{-}\mathsf{KS}}(\mathcal{A})\), that is,

\[
\mathsf{Adv}_{\mathsf{pUAKE}}^{\mathsf{FU}_1\text{-}\mathsf{KS}}(\mathcal{A}) = \mathsf{Adv}^{G_0}(\mathcal{A}).
\]

**Game \(G_1\) (Guessing \(\pi^{\mathsf{Test}}\).actor, \(\pi^{\mathsf{Test}}\), and \(\pi^{\mathsf{FirstMatch}}\)).** In game \(G_1\), we first guess the actor identity of the test session, and further guess the test session \(\pi^{\mathsf{Test}}\) and its corresponding (unique) FirstMatch session \(\pi^{\mathsf{FirstMatch}}\). If any of the guesses is incorrect, the game is aborted. Concretely, we sample \(P^*\) uniformly from the \(N\) parties, and sample two session instances \(\pi, \pi'\) uniformly from the \(S\) sessions, respectively. If any of the guesses is incorrect (i.e., \(P^* \neq \pi^{\mathsf{Test}}.\mathsf{actor}\), or \(\pi \neq \pi^{\mathsf{Test}}\), or \(\pi' \neq \pi^{\mathsf{FirstMatch}}\)), the game is aborted. The probability of guessing correctly is \(1/(NS^2)\), and therefore

\[
\mathsf{Adv}^{G_0}(\mathcal{A}) \le NS^2\,\mathsf{Adv}^{G_1}(\mathcal{A}).
\]

**Game \(G_2\) (Random \(\mathsf{K}_A\)).** In this game, we replace the KEM key \(\mathsf{K}_A\) in the tested session \(\pi\) and its (unique) FirstMatch session \(\pi'\) with an independently uniform key \(\tilde{k} \leftarrow_{\$} \mathcal{K}\). For any adversary \(\mathcal{A}\) that can distinguish \(G_1\) from \(G_2\), we construct an adversary \(\mathcal{B}_1\) against the IND-SCCA security for AFS-KEM. Adversary \(\mathcal{B}_1\) interacts with its AFS-KEM challenger and receives a tuple \((\mathsf{cpk}^*, \mathsf{pk}_s^*, \mathsf{seed}_e^*, \mathsf{ct}^*, \mathsf{K}_b^*)\), where \(\mathsf{K}_b^*\) equals the real encapsulated key if \(b = 0\) and a uniform random key if \(b = 1\). It then simulates the view of \(\mathcal{A}\) as in \(G_2\), except for the following changes.

- \(\mathcal{B}_1\) sets \(\mathsf{pk}_s^*\) as the long-term public key of \(P^*\), and generates long-term key pairs \((\mathsf{pk}_U, \mathsf{sk}_U)\) honestly for all other parties. It embeds \((\mathsf{cpk}^*, \mathsf{ct}^*)\) into the tested session \(\pi\) and its corresponding FirstMatch session \(\pi'\), and uses \(\mathsf{K}_b^*\) as the KEM key in both sessions. Using \(\mathsf{seed}_e^*\) and \(\mathsf{K}_b^*\), \(\mathcal{B}_1\) can simulate both sessions according to the protocol specification.

<!-- PDF page 67 -->

- For each non-tested session \(\hat{\pi} \neq \pi\) of \(P^*\) with \(\hat{\pi}.\mathsf{role} = \mathsf{Init}\), \(\mathcal{B}_1\) independently queries \(\mathcal{O}^{\mathsf{EKeyGen()}}\) to obtain a fresh tuple \((\mathsf{cpk}, \mathsf{pk}_e, \mathsf{sk}_e, \mathsf{seed})\) for the session and sets the first protocol message to be \(\mathsf{cpk}\). Upon receiving the corresponding KEM ciphertext \(\mathsf{ct}\) for \(\hat{\pi}\), \(\mathcal{B}_1\) queries \(\mathcal{O}^{\mathsf{Dec}}(\mathsf{cpk}, \mathsf{ct})\) to obtain the KEM key \(\mathsf{K}_A\) and continues the simulation of that session honestly. Notably, we have \(\mathsf{cpk} \neq \mathsf{cpk}^*\) by the assumption that all honestly generated \(\mathsf{cpk}_A\) are distinct.

When \(b = 0\), \(\mathcal{B}_1\) perfectly simulates \(G_1\), as long as the KEM ciphertext received by \(\pi\) is always correctly decapsulated. In \(G_1\), \(\pi\) performs the decapsulation of the KEM ciphertext, which could potentially differ from the encapsulated key. In the simulation, \(\mathcal{B}_1\) always uses the real encapsulated key. This difference is quantified by the \(\delta\)-correctness of the underlying AFS-KEM. That is, \(\lvert \Pr[\mathcal{B}_1 \Rightarrow 1 : b = 0] - \Pr[G_1^{\mathcal{A}} \Rightarrow 1] \rvert \le \delta\). When \(b = 1\), \(\mathcal{B}_1\) perfectly simulates \(G_2\), that is \(\Pr[\mathcal{B}_1 \Rightarrow 1 : b = 1] = \Pr[G_2^{\mathcal{A}} \Rightarrow 1]\). Therefore, we have

\[
\left\lvert \mathsf{Adv}^{G_1}(\mathcal{A}) - \mathsf{Adv}^{G_2}(\mathcal{A}) \right\rvert \le 2\,\mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{IND\text{-}SCCA}}(\mathcal{B}_1) + \delta .
\]

**Game \(G_3\) (Random \(\mathsf{K}_{\mathsf{SESSION}}\), \(\mathsf{K}^A_{\mathsf{ENC}}\)).** In this game, we replace the session keys \(\mathsf{K}_{\mathsf{SESSION}}\) in \(\pi\) and \(\pi'\) with the same independently sampled uniform key \(\hat{\mathsf{K}}_{\mathsf{SESSION}}\). Moreover, we replace the keys \(\mathsf{K}^A_{\mathsf{ENC}}\) in \(\pi\) and \(\pi'\) with the same independently sampled uniform key \(\hat{\mathsf{K}}^A_{\mathsf{ENC}}\). For any adversary that can distinguish \(G_2\) from \(G_3\), we construct an adversary \(\mathcal{Z}\) against the IND-PRG security of the PRG as follows. \(\mathcal{Z}\) receives a value \(y_b\) from its challenger. If \(b = 0\), then \(y_b = \mathsf{PRG}(k)\), where \(k \leftarrow_{\$} \mathcal{K}\). If \(b = 1\), then \(y_b\) is uniformly chosen from the output space of the PRG. Adversary \(\mathcal{Z}\) then perfectly simulates the game for \(\mathcal{A}\) as \(G_2\), except that it uses \(y_b\) as the pair \((\mathsf{K}_{\mathsf{SESSION}}, \mathsf{K}^A_{\mathsf{ENC}})\) in the sessions \(\pi\) and \(\pi'\). Note that when \(b = 0\), the simulation is identical to \(G_2\), and when \(b = 1\), it is identical to \(G_3\). That is \(\Pr[\mathcal{Z} \Rightarrow 1 : b = 0] = \Pr[G_2^{\mathcal{A}} \Rightarrow 1]\) and \(\Pr[\mathcal{Z} \Rightarrow 1 : b = 1] = \Pr[G_3^{\mathcal{A}} \Rightarrow 1]\). Therefore, we have

\[
\left\lvert \mathsf{Adv}^{G_2}(\mathcal{A}) - \mathsf{Adv}^{G_3}(\mathcal{A}) \right\rvert \le \mathsf{Adv}_{\mathsf{PRG}}^{\mathsf{IND\text{-}PRG}}(\mathcal{Z}).
\]

**Game \(G_4\) (Peer acceptance implies a matching session).** In this game, we abort if \(\pi'\) accepts, but \(\pi'\) is not the matching session of \(\pi\), which we define as the \(\mathsf{BAD}\) event. Since games \(G_3\) and \(G_4\) are identical unless the \(\mathsf{BAD}\) event occurs, we have

\[
\left\lvert \mathsf{Adv}^{G_3}(\mathcal{A}) - \mathsf{Adv}^{G_4}(\mathcal{A}) \right\rvert \le \Pr[\mathsf{BAD} : G_3].
\]

Next, we analyze \(\Pr[\mathsf{BAD} : G_3]\). If \(\mathsf{BAD}\) occurs in \(G_3\), then the adversary has tampered with the third message flow between \(\pi\) and \(\pi'\). Specifically, the pair \((\mathsf{id}_{P^*}, \mathsf{c}_{\mathsf{seed}})\) sent by \(\pi\) differs from \((\mathsf{id}', \mathsf{c}'_{\mathsf{seed}})\) received by \(\pi'\). We consider the following two cases:

- **Case 1:** If \(\mathsf{id}_{P^*} \neq \mathsf{id}'\), we construct an adversary \(\mathcal{C}\) against the SPK-Bind security of AFS-KEM as follows. \(\mathcal{C}\) receives the challenge tuple \((\mathsf{cpk}^*, \mathsf{seed}_e^*, \mathsf{pk}_s^*, \mathsf{sk}_s^*, \overline{\mathsf{pk}}_s^*, \overline{\mathsf{sk}}_s^*)\) and perfectly simulates Game \(G_3\) for \(\mathcal{A}\), except that it first samples \(B^*\) uniformly from among the \(N\) parties and aborts if \(B^* \neq \mathsf{id}'\). Notably, \(\mathcal{C}\) guesses correctly with probability \(1/N\). Then \(\mathcal{C}\) sets \(\mathsf{pk}_{P^*} = \mathsf{pk}_s^*\) and \(\mathsf{pk}_{B^*} = \overline{\mathsf{pk}}_s^*\). Moreover, \(\mathcal{C}\) embeds \(\mathsf{seed}_A = \mathsf{seed}_e^*\) and \(\mathsf{cpk}_A = \mathsf{cpk}^*\) into \(\pi\). When \(\pi'\) receives a pair \((\mathsf{id}', \mathsf{c}'_{\mathsf{seed}})\), \(\mathcal{C}\) honestly decrypts \(\mathsf{c}'_{\mathsf{seed}}\) and outputs the corresponding \(\mathsf{seed}'_e\) to its challenger. Let \((\mathsf{pk}'_e, \mathsf{sk}'_e) \leftarrow \mathsf{EKeyGen}_c(\mathsf{cpk}^*, \mathsf{seed}'_e)\) and \(\mathsf{pk}'_s \leftarrow \mathsf{ExtractPK}(\mathsf{cpk}^*, \mathsf{pk}'_e)\). Since \(\mathsf{CA}_{\mathsf{Verf}}(\mathsf{id}', \mathsf{pk}'_s) = 1\) and \(\mathsf{pk}_{\mathsf{id}'} = \overline{\mathsf{pk}}_s^*\), we conclude that \(\mathsf{pk}'_s = \overline{\mathsf{pk}}_s^*\) by the security of CA. Therefore, if the \(\mathsf{BAD}\) event occurs in this case and \(\mathcal{C}\) guesses correctly, then \(\mathcal{C}\) wins its static public-key binding game. Hence, \(\Pr[\mathsf{BAD} : \text{Case } 1] \le N \cdot \mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{SPK\text{-}Bind}}(\mathcal{C})\).
- **Case 2:** If \(\mathsf{id}_{P^*} = \mathsf{id}'\) and \(\mathsf{c}_{\mathsf{seed}} \neq \mathsf{c}'_{\mathsf{seed}}\), we also construct an adversary \(\mathcal{C}\)<sup>16</sup> against the SPK-Bind security of AFS-KEM as follows. \(\mathcal{C}\) receives the challenge tuple \((\mathsf{cpk}^*, \mathsf{seed}_e^*, \mathsf{pk}_s^*, \mathsf{sk}_s^*, \overline{\mathsf{pk}}_s^*, \overline{\mathsf{sk}}_s^*)\) and perfectly simulates Game \(G_3\) for \(\mathcal{A}\), except that \(\mathcal{C}\) sets \(\mathsf{pk}_{P^*} = \mathsf{pk}_s^*\). Moreover, \(\mathcal{C}\) embeds \(\mathsf{seed}_A = \mathsf{seed}_e^*\) and \(\mathsf{cpk}_A = \mathsf{cpk}^*\) into \(\pi\). When \(\pi'\) receives a valid pair \((\mathsf{id}_{P^*}, \mathsf{c}'_{\mathsf{seed}})\), \(\mathcal{C}\) honestly decrypts \(\mathsf{c}'_{\mathsf{seed}}\) and outputs the corresponding \(\mathsf{seed}'_e\) to its challenger. Let \((\mathsf{pk}'_e, \mathsf{sk}'_e) \leftarrow \mathsf{EKeyGen}_c(\mathsf{cpk}^*, \mathsf{seed}'_e)\) and \(\mathsf{pk}'_s \leftarrow \mathsf{ExtractPK}(\mathsf{cpk}^*, \mathsf{pk}'_e)\). Since \(\mathsf{CA}_{\mathsf{Verf}}(\mathsf{id}_{P^*}, \mathsf{pk}'_s) = 1\) and \(\mathsf{c}'_{\mathsf{seed}} \neq \mathsf{c}_{\mathsf{seed}}\), we have \(\mathsf{pk}'_s = \mathsf{pk}_s^*\) and \(\mathsf{seed}'_e \neq \mathsf{seed}_e^*\). Therefore, if the \(\mathsf{BAD}\) event occurs in this case, then \(\mathcal{C}\) also wins the static public-key binding game. Hence, \(\Pr[\mathsf{BAD} : \text{Case } 2] \le \mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{SPK\text{-}Bind}}(\mathcal{C})\).

<sup>16</sup> We reuse the notation \(\mathcal{C}\) for simplicity.

<!-- PDF page 68 -->

Combining the two cases, we have

\[
\left\lvert \mathsf{Adv}^{G_3}(\mathcal{A}) - \mathsf{Adv}^{G_4}(\mathcal{A}) \right\rvert \le (N+1) \cdot \mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{SPK\text{-}Bind}}(\mathcal{C}).
\]

**Analysis of \(G_4\).** In \(G_4\), the session key \(\mathsf{K}_{\mathsf{SESSION}}\) of the tested session \(\pi\) is uniformly sampled, and there may be one accepted session (which must be the matching session) that uses the same session key \(\mathsf{K}_{\mathsf{SESSION}}\). Note that all session keys in other accepted sessions are independent of \(\mathsf{K}_{\mathsf{SESSION}}\) right now. Since we do not allow the adversary to reveal the session key in the matching session of \(\pi\), we have

\[
\mathsf{Adv}^{G_4}(\mathcal{A}) = 0.
\]

Combining all the bounds derived above completes the proof. \(\square\)

**Lemma 10.4.** With the notations and assumptions of the proof of Theorem 10.2, there exist adversaries \(\mathcal{B}_2\), \(\mathcal{C}\), \(\mathcal{D}\), and \(\mathcal{Z}\), running in time comparable to that of \(\mathcal{A}\), such that

\[
\begin{aligned}
\mathsf{Adv}_{\mathsf{pUAKE}}^{\mathsf{FU}_2\text{-}\mathsf{KS}}(\mathcal{A}) &\le NS \left( 2\,\mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{IND\text{-}LCK\text{-}SCCA}}(\mathcal{B}_2) + (N+1)S \cdot \mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{SPK\text{-}Bind}}(\mathcal{C}) + \mathsf{Adv}_{\mathsf{PRG}}^{\mathsf{IND\text{-}PRG}}(\mathcal{Z}) + S\delta \right) \\
\mathsf{Adv}_{\mathsf{pUAKE}}^{\mathsf{FU}_5\text{-}\mathsf{KS}}(\mathcal{A}) &\le NS \left( 2\,\mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{IND\text{-}LCK\text{-}SCCA}}(\mathcal{B}_2) + \mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{RSPK\text{-}Bind}}(\mathcal{D}) + \mathsf{Adv}_{\mathsf{PRG}}^{\mathsf{IND\text{-}PRG}}(\mathcal{Z}) + S\delta \right)
\end{aligned}
\]

*Proof.* In this lemma, we analyze both \(\mathsf{Adv}_{\mathsf{pUAKE}}^{\mathsf{FU}_2\text{-}\mathsf{KS}}(\mathcal{A})\) and \(\mathsf{Adv}_{\mathsf{pUAKE}}^{\mathsf{FU}_5\text{-}\mathsf{KS}}(\mathcal{A})\), since their proofs follow a similar structure. We first present a complete proof for Case \(\mathsf{FU}_2\), and then show how to adapt the argument to Case \(\mathsf{FU}_5\).

**Game \(G_0\).** This game corresponds to the original game for \(\mathsf{Adv}_{\mathsf{pUAKE}}^{\mathsf{FU}_2\text{-}\mathsf{KS}}(\mathcal{A})\), that is,

\[
\mathsf{Adv}_{\mathsf{pUAKE}}^{\mathsf{FU}_2\text{-}\mathsf{KS}}(\mathcal{A}) = \mathsf{Adv}^{G_0}(\mathcal{A}).
\]

**Game \(G_1\) (Guessing \(\pi^{\mathsf{Test}}\).peer, \(\pi^{\mathsf{Test}}\)).** In game \(G_1\), we first guess the peer identity of the test session, and further guess the test session \(\pi^{\mathsf{Test}}\). If either guess is incorrect, the game is aborted. Concretely, we sample \(P^*\) uniformly from the \(N\) parties, and sample one session instance \(\pi\) uniformly from the at most \(S\) sessions. If the guess is incorrect (i.e., \(P^* \neq \pi^{\mathsf{Test}}.\mathsf{peer}\) or \(\pi \neq \pi^{\mathsf{Test}}\)), the game is aborted. The probability of guessing correctly is \(1/(NS)\), therefore

\[
\mathsf{Adv}^{G_0}(\mathcal{A}) \le NS \cdot \mathsf{Adv}^{G_1}(\mathcal{A}).
\]

**Game \(G_2\) (Random \(\mathsf{K}_A\)).** In this game, we replace the KEM key \(\mathsf{K}_A\) in the tested session \(\pi\) with an independently uniform key \(\tilde{k} \leftarrow_{\$} \mathcal{K}\). If the unique FirstMatch session \(\pi'\) of \(\pi\) exists, we also replace the \(\mathsf{K}_A\) in \(\pi'\) with the same key \(\tilde{k}\). For any adversary \(\mathcal{A}\) that can distinguish \(G_1\) from \(G_2\), we construct an adversary \(\mathcal{B}_2\) against the IND-LCK-SCCA security of AFS-KEM as follows. Adversary \(\mathcal{B}_2\) first receives \(\mathsf{pk}_s^*\) from its challenger, then sets \(\mathsf{pk}_s^*\) as the long-term public key of \(P^*\), and generates long-term key pairs \((\mathsf{pk}_U, \mathsf{sk}_U)\) honestly for all other parties. It then simulates the view of \(\mathcal{A}\) as in \(G_2\), except for the following changes.

- For each session \(\hat{\pi}\) of \(P^*\) with \(\hat{\pi}.\mathsf{role} = \mathsf{Init}\), \(\mathcal{B}_2\) independently queries \(\mathcal{O}^{\mathsf{EKeyGen}}\) to obtain a fresh tuple \((\mathsf{cpk}, \mathsf{pk}_e, \mathsf{sk}_e, \mathsf{seed})\) for the session and sets the first message of the session to be \(\mathsf{cpk}\). When \(\pi\) receives its \(\mathsf{cpk}'\), \(\mathcal{B}_2\) sets \(\mathsf{cpk}^* = \mathsf{cpk}'\) and forwards it to its challenger. After \(\mathcal{B}_2\) receives \((\mathsf{pk}_s^*, \mathsf{ct}^*, \mathsf{K}_b^*)\) from its challenger, \(\mathcal{B}_2\) embeds \(\mathsf{ct}^*\) into the \(\pi\) and uses \(\mathsf{K}_b^*\) as the KEM key \(\mathsf{K}_A\) in \(\pi\). If there exists a session of \(P^*\) that is the FirstMatch session of \(\pi\) and we denote this session as \(\pi'\), \(\mathcal{B}_2\) also sets \(\mathsf{K}_b^*\) as the KEM key \(\mathsf{K}_A\) in \(\pi'\). Moreover, upon \(P^*\) receiving the corresponding KEM ciphertext \(\mathsf{ct}\) for \(\hat{\pi} \neq \pi'\) with \(\hat{\pi}.\mathsf{role} = \mathsf{Init}\), \(\mathcal{B}_2\) queries the decryption oracle \(\mathcal{O}^{\mathsf{Dec}}(\mathsf{cpk}, \mathsf{ct})\), where \(\mathsf{cpk}\) is the composite public key embedded into session \(\hat{\pi}\) via \(\mathcal{O}^{\mathsf{EKeyGen}}\), to obtain the KEM key \(\mathsf{K}_A\). It then continues the simulation of session \(\hat{\pi}\) honestly.
- When \(\pi\) receives \((\mathsf{id}_{P^*}, \mathsf{c}_{\mathsf{seed}}^{P^*})\), \(\mathcal{B}_2\) decrypts \(\mathsf{c}_{\mathsf{seed}}^{P^*}\) using \(\mathsf{K}_b^*\) to obtain \(\mathsf{seed}_{P^*}\) and outputs \(\mathsf{seed}_{P^*}\) to its challenger. Since \(\pi\) is an accepted session, we have \(\mathsf{CA}_{\mathsf{Verf}}(\mathsf{id}_{P^*}, \mathsf{pk}'_{P^*}) = 1\), where \(\mathsf{pk}'_{P^*} \leftarrow \mathsf{ExtractPK}(\mathsf{cpk}^*, \mathsf{pk}_e^{P^*})\) and \((\mathsf{pk}_e^{P^*}, \cdot) = \mathsf{EKeyGen}_{\mathsf{c}}(\mathsf{cpk}^*, \mathsf{seed}_{P^*})\). Therefore, we have \(\mathsf{pk}'_{P^*} = \mathsf{pk}_s^*\) and \(\mathsf{seed}_{P^*}\) is a valid output for \(\mathcal{B}_2\).

<!-- PDF page 69 -->

When \( b = 0 \), adversary \( \mathcal{B}_2 \) perfectly simulates Game \( G_1 \), except for the case where the ciphertext received by \( \pi' \) (if it exists) is not correctly decapsulated. In \( G_1 \), and if \( \pi' \) exists, \( \pi' \) performs the decapsulation of the ciphertext, which could potentially differ from the encapsulated key. In the simulation, \( \mathcal{B}_2 \) always uses the real corresponding encapsulated key in \( \pi' \). This difference can be bounded by the \( \delta \)-correctness of the underlying AFS-KEM. Specifically, we embed the correctness-failure experiment of AFS-KEM into the guessed session \( \pi' \) and the corresponding session \( \pi \), where \( \pi' \) is guessed uniformly from among the \( S \) sessions with success probability \( 1/S \). Conditioned on the event that the guess is correct, the simulation is perfect, and whenever the above discrepancy occurs, the embedded correctness-failure experiment outputs 1. That is, \( \left\lvert \Pr[\mathcal{B}_2 \Rightarrow 1 : b = 0] - \Pr[G_1^{\mathcal{A}} \Rightarrow 1] \right\rvert \le S\delta \). When \( b = 1 \), \( \mathcal{B}_2 \) perfectly simulates \( G_2 \), that is, \( \Pr[\mathcal{B}_2 \Rightarrow 1 : b = 1] = \Pr[G_2^{\mathcal{A}} \Rightarrow 1] \). Therefore, we have

\[
\left\lvert \mathsf{Adv}^{G_1}(\mathcal{A}) - \mathsf{Adv}^{G_2}(\mathcal{A}) \right\rvert \le 2\,\mathsf{Adv}^{\text{IND-LCK-SCCA}}_{\text{AFS-KEM}}(\mathcal{B}_2) + S\delta .
\]

**Game \( G_3 \) (Random \( \mathsf{K}_{\mathsf{SESSION}} \), \( \mathsf{K}^{A}_{\mathsf{ENC}} \)).** In this game, we replace the keys \( \mathsf{K}_{\mathsf{SESSION}} \) and \( \mathsf{K}^{A}_{\mathsf{ENC}} \) in \( \pi \) with independently sampled uniform keys \( \hat{\mathsf{K}}_{\mathsf{SESSION}} \) and \( \hat{\mathsf{K}}^{A}_{\mathsf{ENC}} \). If the unique FirstMatch session \( \pi' \) of \( \pi \) exists, we also replace the \( \mathsf{K}_{\mathsf{SESSION}} \) and \( \mathsf{K}^{A}_{\mathsf{ENC}} \) in \( \pi' \) with the same keys \( \hat{\mathsf{K}}_{\mathsf{SESSION}} \) and \( \hat{\mathsf{K}}^{A}_{\mathsf{ENC}} \). For any PPT adversary that can distinguish \( G_2 \) from \( G_3 \), we construct an adversary \( \mathcal{Z} \) against the IND-PRG security of the PRG as follows. \( \mathcal{Z} \) receives a value \( y_b \) from its challenger. If \( b = 0 \), then \( y_b = \mathsf{PRG}(k) \), where \( k \) is uniformly chosen from \( \mathcal{K} \). If \( b = 1 \), then \( y_b \) is uniformly chosen from the output space of the PRG. Adversary \( \mathcal{Z} \) then perfectly simulates \( G_2 \) for \( \mathcal{A} \), except that it uses \( y_b \) as the pair \( (\mathsf{K}_{\mathsf{SESSION}}, \mathsf{K}^{A}_{\mathsf{ENC}}) \) in the sessions \( \pi \) and \( \pi' \) (if it exists). Note that when \( b = 0 \), the simulation is identical to \( G_2 \), and when \( b = 1 \), it is identical to \( G_3 \). Therefore, we have

\[
\left\lvert \mathsf{Adv}^{G_2}(\mathcal{A}) - \mathsf{Adv}^{G_3}(\mathcal{A}) \right\rvert \le \mathsf{Adv}^{\text{IND-PRG}}_{\text{PRG}}(\mathcal{Z}) .
\]

**Game \( G_4 \) (Peer acceptance implies a matching session).** In this game, we abort if the unique FirstMatch session \( \pi' \) of \( \pi \) exists and \( \pi' \) accepts, but \( \pi' \) is not the matching session of \( \pi \); we denote this event by \( \mathsf{BAD} \). Since games \( G_3 \) and \( G_4 \) are identical unless the \( \mathsf{BAD} \) event occurs, we have

\[
\left\lvert \mathsf{Adv}^{G_3}(\mathcal{A}) - \mathsf{Adv}^{G_4}(\mathcal{A}) \right\rvert \le \Pr[\mathsf{BAD} : G_3] .
\]

Next, we analyze \( \Pr[\mathsf{BAD} : G_3] \). Note that if the \( \mathsf{BAD} \) event occurs, then the adversary has tampered with the third message sent by \( \pi' \). Specifically, the pair \( (\mathsf{id}', \mathsf{c}'_{\mathsf{seed}}) \) sent by \( \pi' \) differs from \( (\mathsf{id}_{P^*}, \mathsf{c}_{\mathsf{seed}}) \) received by \( \pi \). We consider the following two cases:

- **Case 1:** If \( \mathsf{id}_{P^*} \ne \mathsf{id}' \), we construct an adversary \( \mathcal{C} \) against the SPK-Bind security of AFS-KEM as follows. \( \mathcal{C} \) receives the challenge tuple \( (\mathsf{cpk}^*, \mathsf{seed}^*_e, \mathsf{pk}^*_s, \mathsf{sk}^*_s, \overline{\mathsf{pk}}^*_s, \overline{\mathsf{sk}}^*_s) \) and perfectly simulates Game \( G_3 \) for \( \mathcal{A} \), except that it first samples \( B^* \) uniformly from among the \( N \) parties and \( \pi' \) uniformly from among the \( S \) sessions, aborting if \( B^* \ne \mathsf{id}' \) or \( \pi' \ne \pi^{\mathsf{FirstMatch}} \). Thus, \( \mathcal{C} \) guesses correctly with probability \( 1/(NS) \). Then \( \mathcal{C} \) sets \( \mathsf{pk}_{B^*} = \mathsf{pk}^*_s \) and \( \mathsf{pk}_{P^*} = \overline{\mathsf{pk}}^*_s \). Moreover, \( \mathcal{C} \) embeds \( \mathsf{seed}_A = \mathsf{seed}^*_e \) and \( \mathsf{cpk}_A = \mathsf{cpk}^* \) into \( \pi' \). When \( \pi \) receives a valid pair \( (\mathsf{id}_{P^*}, \mathsf{c}_{\mathsf{seed}}) \), \( \mathcal{C} \) honestly decrypts \( \mathsf{c}_{\mathsf{seed}} \) and outputs the corresponding \( \mathsf{seed}_e \) to its challenger. Let \( (\mathsf{pk}'_e, \mathsf{sk}'_e) \leftarrow \mathsf{EKeyGen}_c(\mathsf{cpk}^*, \mathsf{seed}_e) \) and \( \mathsf{pk}'_s \leftarrow \mathsf{ExtractPK}(\mathsf{cpk}^*, \mathsf{pk}'_e) \). Since \( \mathsf{CA}_{\mathsf{Verf}}(\mathsf{id}_{P^*}, \mathsf{pk}'_s) = 1 \) and \( \mathsf{pk}_{P^*} = \overline{\mathsf{pk}}^*_s \), we have \( \mathsf{pk}'_s = \overline{\mathsf{pk}}^*_s \) by the security of CA. Therefore, if the \( \mathsf{BAD} \) event occurs in this case and \( \mathcal{C} \) guesses correctly, then \( \mathcal{C} \) wins its static public-key binding game. Hence, \( \Pr[\mathsf{BAD} : \text{Case 1}] \le NS \cdot \mathsf{Adv}^{\text{SPK-Bind}}_{\text{AFS-KEM}}(\mathcal{C}) \).
- **Case 2:** If \( \mathsf{id}_{P^*} = \mathsf{id}' \) and \( \mathsf{c}_{\mathsf{seed}} \ne \mathsf{c}'_{\mathsf{seed}} \), we also construct an adversary \( \mathcal{C} \)<sup>17</sup> against the SPK-Bind security of AFS-KEM as follows. \( \mathcal{C} \) receives the challenge tuple \( (\mathsf{cpk}^*, \mathsf{seed}^*_e, \mathsf{pk}^*_s, \mathsf{sk}^*_s, \overline{\mathsf{pk}}^*_s, \overline{\mathsf{sk}}^*_s) \) and perfectly simulates Game \( G_3 \) for \( \mathcal{A} \), except that it first samples \( \pi' \) uniformly from among the \( S \) sessions, aborting if \( \pi' \ne \pi^{\mathsf{FirstMatch}} \). Thus, \( \mathcal{C} \) guesses correctly with probability \( 1/S \). It then sets \( \mathsf{pk}_{P^*} = \mathsf{pk}^*_s \). Moreover, \( \mathcal{C} \) embeds \( \mathsf{seed}_A = \mathsf{seed}^*_e \) and \( \mathsf{cpk}_A = \mathsf{cpk}^* \) into \( \pi' \). When \( \pi \) receives a valid pair \( (\mathsf{id}_{P^*}, \mathsf{c}_{\mathsf{seed}}) \), \( \mathcal{C} \) honestly decrypts \( \mathsf{c}_{\mathsf{seed}} \) and outputs the corresponding \( \mathsf{seed}_e \) to its challenger. Let \( (\mathsf{pk}'_e, \mathsf{sk}'_e) \leftarrow \mathsf{EKeyGen}_c(\mathsf{cpk}^*, \mathsf{seed}_e) \) and \( \mathsf{pk}'_s \leftarrow \mathsf{ExtractPK}(\mathsf{cpk}^*, \mathsf{pk}'_e) \). Since \( \mathsf{CA}_{\mathsf{Verf}}(\mathsf{id}_{P^*}, \mathsf{pk}'_s) = 1 \) and \( \mathsf{c}_{\mathsf{seed}} \ne \mathsf{c}'_{\mathsf{seed}} \), we have \( \mathsf{pk}'_s = \mathsf{pk}^*_s \) and \( \mathsf{seed}_e \ne \mathsf{seed}^*_e \). Therefore, if the \( \mathsf{BAD} \) event occurs in this case and \( \mathcal{C} \) guesses correctly, then \( \mathcal{C} \) also wins the static public-key binding game. Hence, \( \Pr[\mathsf{BAD} : \text{Case 2}] \le S \cdot \mathsf{Adv}^{\text{SPK-Bind}}_{\text{AFS-KEM}}(\mathcal{C}) \).

<sup>17</sup> We reuse the notation \( \mathcal{C} \) for simplicity.

<!-- PDF page 70 -->

Combining the two cases, we have

\[
\left\lvert \mathsf{Adv}^{G_3}(\mathcal{A}) - \mathsf{Adv}^{G_4}(\mathcal{A}) \right\rvert \le (N+1)S \cdot \mathsf{Adv}^{\text{SPK-Bind}}_{\text{AFS-KEM}}(\mathcal{C}) .
\]

**Analysis of \( G_4 \).** In \( G_4 \), the session key \( \mathsf{K}_{\mathsf{SESSION}} \) of the tested session \( \pi \) is uniformly random for \( \mathcal{A} \), and there may be one accepted session (which must be the matching session) that uses the same session key \( \mathsf{K}_{\mathsf{SESSION}} \) and we do not allow the adversary to reveal this session key for the matching session of \( \pi \). Note that all session keys in other accepted sessions are independent of \( \mathsf{K}_{\mathsf{SESSION}} \). Therefore, we have

\[
\mathsf{Adv}^{G_4}(\mathcal{A}) = 0 .
\]

Combining all the bounds derived above completes the proof for case \( \mathsf{FU}_2 \).

**Proof for Case \( \boldsymbol{\mathsf{FU}_{5}} \).** In this case, we show that the event \( \mathsf{FU}_5 \) occurs only with negligible probability. Notably, the Init-Explicit Authentication analysis for pUAKE is essentially identical to the analysis of \( \mathsf{FU}_5 \), except for Game \( G_5' \). Here, in \( G_5' \) we abort if the \( \mathsf{FirstMatch} \) session of the tested session does not exist. In contrast, in the Init-Explicit Authentication analysis (Theorem 10.8), we abort if the corresponding \( \mathsf{Match} \) session does not exist.

**Game \( G_0' \).** This game corresponds to the original game for \( \mathsf{Adv}^{\mathsf{FU}_5\text{-KS}}_{\mathsf{pUAKE}}(\mathcal{A}) \), that is,

\[
\mathsf{Adv}^{\mathsf{FU}_5\text{-KS}}_{\mathsf{pUAKE}}(\mathcal{A}) = \mathsf{Adv}^{G_0'}(\mathcal{A}) .
\]

**Game \( G_1' \) (Guessing \( \pi^{\mathsf{Test}}.\mathsf{peer} \), \( \pi^{\mathsf{Test}} \)).** This is the same game as \( G_1 \) for \( \mathsf{FU}_2 \). That is, we sample \( P^* \) uniformly from the \( N \) parties, and sample one session instance \( \pi \) uniformly from the at most \( S \) sessions. If the guess is incorrect (i.e., \( P^* \ne \pi^{\mathsf{Test}}.\mathsf{peer} \) or \( \pi \ne \pi^{\mathsf{Test}} \)), the game is aborted. The probability of guessing correctly is \( 1/(NS) \); therefore,

\[
\mathsf{Adv}^{G_0'}(\mathcal{A}) \le NS \cdot \mathsf{Adv}^{G_1'}(\mathcal{A}) .
\]

**Game \( G_2' \) (New win condition).** In this game, we change the condition for the adversary to win. An instance of \( G_2' \) is won by the adversary \( \mathcal{A} \) if and only if \( \pi^{\mathsf{Test}} \) accepts and nothing makes the instance of the game invalid (as per the conditions of \( G_1' \)). We stop the game at the moment when \( \pi^{\mathsf{Test}} \) accepts. Note that in \( G_2' \), the \( \mathsf{Test} \) query is not requested for \( \pi^{\mathsf{Test}} \), and in all valid instances, \( P^* \) remains uncorrupted. For \( G_1' \) to be won, any instance of \( G_1' \) needs to satisfy the win conditions of \( G_2' \). Thus, we have

\[
\mathsf{Adv}^{G_1'}(\mathcal{A}) \le \mathsf{Adv}^{G_2'}(\mathcal{A}) .
\]

**Game \( G_3' \) (Random \( \mathsf{K}_A \)).** In this game, we replace the KEM key \( \mathsf{K}_A \) in the tested session \( \pi \) with an independently uniform key \( \tilde{k} \xleftarrow{\$} \mathcal{K} \). If the unique \( \mathsf{FirstMatch} \) session \( \pi' \) of \( \pi \) exists, we also replace the \( \mathsf{K}_A \) in \( \pi' \) with the same key \( \tilde{k} \xleftarrow{\$} \mathcal{K} \). To study the difference in advantage between \( G_2' \) and \( G_3' \), we use the same argument as in Game \( G_2 \) for the case of \( \mathsf{FU}_2 \). This argument shows that we can construct an adversary \( \mathcal{B}_2 \) against the IND-LCK-SCCA security of AFS-KEM such that

\[
\left\lvert \mathsf{Adv}^{G_2'}(\mathcal{A}) - \mathsf{Adv}^{G_3'}(\mathcal{A}) \right\rvert \le 2\,\mathsf{Adv}^{\text{IND-LCK-SCCA}}_{\text{AFS-KEM}}(\mathcal{B}_2) + S\delta .
\]

**Game \( G_4' \) (Random \( \mathsf{K}_{\mathsf{SESSION}} \), \( \mathsf{K}^{A}_{\mathsf{ENC}} \)).** In this game, we replace the keys \( \mathsf{K}_{\mathsf{SESSION}} \) and \( \mathsf{K}^{A}_{\mathsf{ENC}} \) in \( \pi \) with independently sampled uniform keys \( \hat{\mathsf{K}}_{\mathsf{SESSION}} \) and \( \hat{\mathsf{K}}^{A}_{\mathsf{ENC}} \). If the unique \( \mathsf{FirstMatch} \) session \( \pi' \) of \( \pi \) exists, we also replace the \( \mathsf{K}_{\mathsf{SESSION}} \) and \( \mathsf{K}^{A}_{\mathsf{ENC}} \) in \( \pi' \) with the same keys \( \hat{\mathsf{K}}_{\mathsf{SESSION}} \) and \( \hat{\mathsf{K}}^{A}_{\mathsf{ENC}} \). To study the difference in advantage between \( G_3' \) and \( G_4' \), we use the same argument as in Game \( G_3 \) for the case of \( \mathsf{FU}_2 \). Thus, we can construct an adversary \( \mathcal{Z} \) against the IND-PRG security of the PRG such that

\[
\left\lvert \mathsf{Adv}^{G_3'}(\mathcal{A}) - \mathsf{Adv}^{G_4'}(\mathcal{A}) \right\rvert \le \mathsf{Adv}^{\text{IND-PRG}}_{\text{PRG}}(\mathcal{Z}) .
\]

**Game \( G_5' \) (FirstMatch session).** In this game, we define the event that the \( \mathsf{FirstMatch} \) session \( \pi^{\mathsf{FirstMatch}} \) of the test session \( \pi \) does not exist as the \( \mathsf{BAD} \) event, and abort if \( \mathsf{BAD} \) occurs. Note that whenever the \( \mathsf{FU}_5 \) event occurs in this game, the game aborts. Therefore,

\[
\mathsf{Adv}^{G_5'}(\mathcal{A}) = 0 .
\]

<!-- PDF page 71 -->

It is evident that \( \left\lvert \mathsf{Adv}^{G_4'}(\mathcal{A}) - \mathsf{Adv}^{G_5'}(\mathcal{A}) \right\rvert \le \Pr[\mathsf{BAD} : G_4'] \). Next, we analyze \( \Pr[\mathsf{BAD} : G_4'] \). In Game \( G_4' \), the key \( \mathsf{K}^{A}_{\mathsf{ENC}} \) of the tested session \( \pi \) is uniformly random from the adversary's view. Since the test session \( \pi \) accepts without any \( \mathsf{FirstMatch} \) session, the key \( \mathsf{K}^{A}_{\mathsf{ENC}} \) is never used in any other session. Therefore, \( \mathsf{seed}'_A = \mathsf{K}^{A}_{\mathsf{ENC}} \oplus \mathsf{c}^{A}_{\mathsf{seed}} \) is uniformly random from the adversary's view. In this case, we can construct an adversary \( \mathcal{D} \) against the RSPK-Bind security of AFS-KEM as follows. Specifically, \( \mathcal{D} \) receives \( (\mathsf{pk}^*_s, \mathsf{sk}^*_s) \) and perfectly simulates the game for \( \mathcal{A} \) as in \( G_4' \), except that it sets \( \mathsf{pk}_{P^*} = \mathsf{pk}^*_s \) and outputs the composite key \( \mathsf{cpk}_A \) in session \( \pi \) to its challenger. After \( \mathcal{D} \) receives \( \mathsf{seed}_e \), it defines \( \mathsf{K}^{A}_{\mathsf{ENC}} = \mathsf{seed}_e \oplus \mathsf{c}^{A}_{\mathsf{seed}} \) in session \( \pi \), where \( \mathsf{c}^{A}_{\mathsf{seed}} \) is received in \( \pi \). Let \( (\mathsf{pk}'_e, \mathsf{sk}'_e) = \mathsf{EKeyGen}_c(\mathsf{cpk}_A, \mathsf{seed}_e) \) and \( \mathsf{pk}'_s = \mathsf{ExtractPK}(\mathsf{cpk}_A, \mathsf{pk}'_e) \). Since \( \mathsf{CA}_{\mathsf{Verf}}(\mathsf{id}_{P^*}, \mathsf{pk}'_s) = 1 \) and \( \mathsf{pk}_{P^*} = \mathsf{pk}^*_s \), we have \( \mathsf{pk}'_s = \mathsf{pk}^*_s \) by the security of CA. Therefore, if the \( \mathsf{BAD} \) event occurs in this case, then \( \mathcal{D} \) wins the RSPK-Bind game. Consequently, we have \( \Pr[\mathsf{BAD} : G_4'] \le \mathsf{Adv}^{\text{RSPK-Bind}}_{\text{AFS-KEM}}(\mathcal{D}) \) and

\[
\left\lvert \mathsf{Adv}^{G_4'}(\mathcal{A}) - \mathsf{Adv}^{G_5'}(\mathcal{A}) \right\rvert \le \mathsf{Adv}^{\text{RSPK-Bind}}_{\text{AFS-KEM}}(\mathcal{D}) .
\]

Combining all the bounds derived above completes the proof for case \( \mathsf{FU}_5 \). \( \square \)

**Lemma 10.5.** With the notations and assumptions of the proof of Theorem 10.2, and with PRG modeled as a random oracle \( \mathsf{G} \) to which the adversary makes at most \( q_{\mathsf{G}} \) queries, there exist adversaries \( \mathcal{B}_3 \), \( \mathcal{C} \), and \( \mathcal{F} \), running in time comparable to that of \( \mathcal{A} \), such that

\[
\begin{aligned}
\mathsf{Adv}^{\mathsf{FU}_3\text{-KS}}_{\mathsf{pUAKE}}(\mathcal{A}) &\le NS^2 \left( 2\,\mathsf{Adv}^{\text{IND-ECPA}}_{\text{AFS-KEM}}(\mathcal{B}_3) + \frac{q_{\mathsf{G}}}{\lvert \mathcal{K} \rvert} + \delta \right) \\
&\quad + NS^2 \left( 2S \cdot \mathsf{Adv}^{\text{Key-Coll}}_{\text{AFS-KEM}}(\mathcal{F}) + (N+1) \cdot \mathsf{Adv}^{\text{SPK-Bind}}_{\text{AFS-KEM}}(\mathcal{C}) \right) .
\end{aligned}
\]

\[
\begin{aligned}
\mathsf{Adv}^{\mathsf{FU}_4\text{-KS}}_{\mathsf{pUAKE}}(\mathcal{A}) &\le NS^2 \left( 2\,\mathsf{Adv}^{\text{IND-ECPA}}_{\text{AFS-KEM}}(\mathcal{B}_3) + \frac{q_{\mathsf{G}}}{\lvert \mathcal{K} \rvert} + \delta \right) \\
&\quad + NS^2 \left( 2S \cdot \mathsf{Adv}^{\text{Key-Coll}}_{\text{AFS-KEM}}(\mathcal{F}) + (N+1) \cdot \mathsf{Adv}^{\text{SPK-Bind}}_{\text{AFS-KEM}}(\mathcal{C}) \right) .
\end{aligned}
\]

*Proof.* We present a unified analysis for Case \( \mathsf{FU}_3 \) and Case \( \mathsf{FU}_4 \) by considering \( \mathsf{Adv}^{(\mathsf{FU}_3 \vee \mathsf{FU}_4)\text{-KS}}_{\mathsf{pUAKE}}(\mathcal{A}) \). It follows that \( \mathsf{Adv}^{\mathsf{FU}_3\text{-KS}}_{\mathsf{pUAKE}}(\mathcal{A}) \le \mathsf{Adv}^{(\mathsf{FU}_3 \vee \mathsf{FU}_4)\text{-KS}}_{\mathsf{pUAKE}}(\mathcal{A}) \) and \( \mathsf{Adv}^{\mathsf{FU}_4\text{-KS}}_{\mathsf{pUAKE}}(\mathcal{A}) \le \mathsf{Adv}^{(\mathsf{FU}_3 \vee \mathsf{FU}_4)\text{-KS}}_{\mathsf{pUAKE}}(\mathcal{A}) \).

**Game \( G_0 \).** This game corresponds to the original game for \( \mathsf{Adv}^{(\mathsf{FU}_3 \vee \mathsf{FU}_4)\text{-KS}}_{\mathsf{pUAKE}}(\mathcal{A}) \). We use the \( \pi, \pi' \) to denote the tested session and its unique \( \mathsf{FirstMatch} \) session, respectively. Moreover, we denote by \( \pi^{\mathsf{Init}} \) (resp. \( \pi^{\mathsf{Resp}} \)) the initiator (resp. responder) session among \( \pi \) and \( \pi' \).Thus,

\[
\mathsf{Adv}^{(\mathsf{FU}_3 \vee \mathsf{FU}_4)\text{-KS}}_{\mathsf{pUAKE}}(\mathcal{A}) = \mathsf{Adv}^{G_0}(\mathcal{A}) .
\]

**Game \( G_1 \) (KEM-Correctness).** In this game, we abort if the decapsulation of \( \mathsf{ct}_A \) in \( \pi^{\mathsf{Init}} \) does not equal the corresponding encapsulated key \( \mathsf{K}_A \) in \( \pi^{\mathsf{Resp}} \). This abort event can be bounded by the \( \delta \)-correctness of AFS-KEM. Specifically, the reduction first guesses \( \pi^{\mathsf{Init}} \) and \( \pi^{\mathsf{Resp}} \) uniformly from among the \( S \) sessions, and guesses \( \pi^{\mathsf{Init}}.\mathsf{actor} \) uniformly from among the \( N \) parties. Notably, the guess is correct with probability \( 1/(NS^2) \). Conditioned on the event that the guess is correct, the reduction can perfectly embed the correctness-failure experiment of AFS-KEM into the guessed sessions \( \pi^{\mathsf{Init}} \) and \( \pi^{\mathsf{Resp}} \). Whenever the abort event occurs, the embedded correctness-failure experiment outputs 1. By the \( \delta \)-correctness of AFS-KEM, we have

\[
\left\lvert \mathsf{Adv}^{G_0}(\mathcal{A}) - \mathsf{Adv}^{G_1}(\mathcal{A}) \right\rvert \le NS^2\delta .
\]

**Game \( G_2 \).** In this game, for notational convenience, let \( K^{\mathsf{Test}} \) denote the encapsulated key \( \mathsf{K}_A \) used in session \( \pi \). We define the \( \mathsf{COLL} \) event as the existence of a session \( \hat{\pi} \notin \{\pi, \pi'\} \) such that \( \hat{\pi}.\mathsf{K}_A = K^{\mathsf{Test}} \). If the \( \mathsf{COLL} \) event occurs, we abort the game. Since games \( G_1 \) and \( G_2 \) are identical unless the \( \mathsf{COLL} \) event occurs, we have

\[
\left\lvert \mathsf{Adv}^{G_1}(\mathcal{A}) - \mathsf{Adv}^{G_2}(\mathcal{A}) \right\rvert \le \Pr[\mathsf{COLL} : G_1] .
\]

Next we analysis the \( \Pr[\mathsf{COLL} : G_1] \) by considering the following two cases:

<!-- PDF page 72 -->

- **Case 1:** \( \hat{\pi}.\mathsf{role} = \mathsf{Init} \). We construct an adversary \( \mathcal{F} \) against the Key-Coll game for AFS-KEM as follows. Adversary \( \mathcal{F} \) first chooses \( g = 1 \) and receives a tuple \( (\mathsf{cpk}^*, \mathsf{pk}^*_s, \mathsf{sk}^*_s, \mathsf{seed}^*_e) \) from its challenger. Adversary \( \mathcal{F} \) guesses the sessions \( \hat{\pi}, \pi, \pi' \) and the party \( \hat{\pi}.\mathsf{actor} \) by sampling \( \hat{\pi}, \pi, \pi' \) uniformly from the \( S \) sessions and sampling \( \hat{\pi}.\mathsf{actor} \) uniformly from the \( N \) parties. Notably, the probability that \( \mathcal{F} \) guesses correctly is at least \( 1/(NS^3) \).

  Adversary \( \mathcal{F} \) then perfectly simulates Game \( G_1 \) for \( \mathcal{A} \), except that it sets \( (\mathsf{pk}^*_s, \mathsf{sk}^*_s) \) as the long-term key pair for \( \hat{\pi}.\mathsf{actor} \) and embeds \( (\mathsf{cpk}^*, \mathsf{seed}^*_e) \) into the session \( \hat{\pi} \). Then, \( \mathcal{F} \) forwards the \( \mathsf{cpk} \) in the session \( \pi \) and \( \pi' \) to its challenger. After receiving the corresponding \( (\mathsf{ct}', K') \) from its challenger, \( \mathcal{F} \) continues the simulation by embedding \( (\mathsf{ct}_A = \mathsf{ct}', \mathsf{K}_A = K') \) into \( \pi \) and \( \pi' \). Finally, when session \( \hat{\pi} \) receives its ciphertext \( \mathsf{ct}'_A \), \( \mathcal{F} \) outputs \( \mathsf{ct}'_A \) to its challenger. Notably, \( \mathcal{F} \) perfectly simulates Game \( G_1 \). If the event \( [\mathsf{COLL} : \text{Case 1}] \) occurs, then we have \( \mathsf{cpk} \ne \mathsf{cpk}^* \) by the assumption that all honestly generated \( \mathsf{cpk} \) values are distinct (as stated at the beginning of Theorem 10.2) and \( \mathsf{Decaps}_{\mathsf{AFS}}(\mathsf{csk}^*, \mathsf{ct}'_A) = K' \). Therefore, adversary \( \mathcal{F} \) wins the Key-Coll game, and hence \( \Pr[\mathsf{COLL} : \text{Case 1}] \le NS^3 \cdot \mathsf{Adv}^{\text{Key-Coll}}_{\text{AFS-KEM}}(\mathcal{F}) \).
- **Case 2:** \( \hat{\pi}.\mathsf{role} = \mathsf{Resp} \). We also construct an adversary \( \mathcal{F} \) against the Key-Coll game for AFS-KEM as follows. Adversary \( \mathcal{F} \) first chooses \( g = 2 \) and receives a tuple \( (\mathsf{cpk}^*, \mathsf{pk}^*_s, \mathsf{sk}^*_s, \mathsf{seed}^*_e, K^*, \mathsf{ct}^*) \) from its challenger. Adversary \( \mathcal{F} \) first guesses the sessions \( \hat{\pi}, \pi^{\mathsf{Init}}, \pi^{\mathsf{Resp}} \), and the party \( \pi^{\mathsf{Init}}.\mathsf{actor} \) by sampling \( \hat{\pi}, \pi^{\mathsf{Init}} \), and \( \pi^{\mathsf{Resp}} \) uniformly from the \( S \) sessions and sampling \( \pi^{\mathsf{Init}}.\mathsf{actor} \) uniformly from the \( N \) parties. Notably, the probability that \( \mathcal{F} \) guesses correctly is at least \( 1/(NS^3) \).

  Adversary \( \mathcal{F} \) then perfectly simulates Game \( G_1 \) for \( \mathcal{A} \), except that it sets \( (\mathsf{pk}^*_s, \mathsf{sk}^*_s) \) as the long-term key pair for \( \pi^{\mathsf{Init}}.\mathsf{actor} \) and sets \( (\mathsf{cpk}_A, \mathsf{seed}_A) = (\mathsf{cpk}^*, \mathsf{seed}^*_e) \) in the session \( \pi^{\mathsf{Init}} \), and embeds \( (\mathsf{ct}_A, \mathsf{K}_A) = (\mathsf{ct}^*, K^*) \) into the session \( \pi^{\mathsf{Init}} \) and \( \pi^{\mathsf{Resp}} \). When session \( \hat{\pi} \) receives its composite public key \( \mathsf{cpk}' \), \( \mathcal{F} \) forwards \( \mathsf{cpk}' \) to its challenger and receives the corresponding \( (\mathsf{ct}', K') \). It then embeds \( (\mathsf{ct}', K') \) into the session \( \hat{\pi} \). Notably, \( \mathcal{F} \) perfectly simulates Game \( G_1 \) for this case. If the event \( [\mathsf{COLL} : \text{Case 2}] \) occurs, then we have \( K' = K^* \). Thus, adversary \( \mathcal{F} \) wins the Key-Coll game, and therefore \( \Pr[\mathsf{COLL} : \text{Case 2}] \le NS^3 \cdot \mathsf{Adv}^{\text{Key-Coll}}_{\text{AFS-KEM}}(\mathcal{F}) \).

Combining the two cases, we obtain

\[
\left\lvert \mathsf{Adv}^{G_1}(\mathcal{A}) - \mathsf{Adv}^{G_2}(\mathcal{A}) \right\rvert \le 2NS^3 \cdot \mathsf{Adv}^{\text{Key-Coll}}_{\text{AFS-KEM}}(\mathcal{F}^{18}) .
\]

**Game \( G_3 \) (Guessing Actor, \( \pi^{\mathsf{Test}} \), and \( \pi^{\mathsf{FirstMatch}} \)).** In Game \( G_3 \), we guess the test session \( \pi^{\mathsf{Test}} \) and its corresponding \( \mathsf{FirstMatch} \) session \( \pi^{\mathsf{FirstMatch}} \), and further guess the identity of \( \pi^{\mathsf{Test}}.\mathsf{actor} \) (resp. \( \pi^{\mathsf{FirstMatch}}.\mathsf{actor} \)) if \( \pi^{\mathsf{Test}}.\mathsf{role} = \mathsf{Init} \) (resp. \( \pi^{\mathsf{Test}}.\mathsf{role} = \mathsf{Resp} \)). If any of these guesses is incorrect, the game is aborted. Concretely, we sample a party \( P^* \) uniformly from the \( N \) parties and sample two session instances \( \pi \) and \( \pi' \) uniformly from the \( S \) sessions. The game aborts if any of the following conditions holds: (i) \( \pi \ne \pi^{\mathsf{Test}} \), (ii) \( \pi' \ne \pi^{\mathsf{FirstMatch}} \), (iii) \( \pi^{\mathsf{Test}}.\mathsf{role} = \mathsf{Init} \) and \( P^* \ne \pi^{\mathsf{Test}}.\mathsf{actor} \), or (iv) \( \pi^{\mathsf{Test}}.\mathsf{role} = \mathsf{Resp} \) and \( P^* \ne \pi^{\mathsf{FirstMatch}}.\mathsf{actor} \). The probability of guessing correctly is \( 1/(NS^2) \), and therefore

\[
\mathsf{Adv}^{G_2}(\mathcal{A}) \le NS^2 \cdot \mathsf{Adv}^{G_3}(\mathcal{A}) .
\]

**Game \( G_4 \) (Peer acceptance implies a matching session).** In this game, we define the \( \mathsf{BAD} \) event as the event that the \( \mathsf{FirstMatch} \) session \( \pi' \) of \( \pi \) accepts but is not the matching session of \( \pi \). If the \( \mathsf{BAD} \) event occurs, we abort the game. If the \( \mathsf{BAD} \) event does not occur, games \( G_3 \) and \( G_4 \) are identical. Therefore, we have \( \left\lvert \mathsf{Adv}^{G_3}(\mathcal{A}) - \mathsf{Adv}^{G_4}(\mathcal{A}) \right\rvert \le \Pr[\mathsf{BAD} : G_3] \). Importantly, after this game hop, the session \( \pi^{\mathsf{Resp}} \) accepts the session key if and only if it is the matching session of \( \pi^{\mathsf{Init}} \), otherwise \( \pi^{\mathsf{Resp}} \) aborts.

Next, we analyze \( \Pr[\mathsf{BAD} : G_3] \). Note that if the \( \mathsf{BAD} \) event occurs, then the pair \( (\mathsf{id}, \mathsf{c}_{\mathsf{seed}}) \) sent by \( \pi^{\mathsf{Init}} \) differs from \( (\mathsf{id}', \mathsf{c}'_{\mathsf{seed}}) \) received by \( \pi^{\mathsf{Resp}} \), and both \( \pi^{\mathsf{Init}} \) and \( \pi^{\mathsf{Resp}} \) accept the session key. We consider the following two cases:

- **Case 1:** If \( \mathsf{id} \ne \mathsf{id}' \), we construct an adversary \( \mathcal{C} \) against the SPK-Bind security of AFS-KEM as follows. Adversary \( \mathcal{C} \) receives a challenge tuple \( (\mathsf{cpk}^*, \mathsf{seed}^*_e, \mathsf{pk}^*_s, \mathsf{sk}^*_s, \overline{\mathsf{pk}}^*_s, \overline{\mathsf{sk}}^*_s) \) and perfectly simulates Game \( G_3 \) for \( \mathcal{A} \), except that it first samples \( B^* \) uniformly from among the \( N \) parties and aborts if \( B^* \ne \pi^{\mathsf{Resp}}.\mathsf{peer} \). Notably, \( \mathcal{C} \) guesses correctly with probability \( 1/N \). Then \( \mathcal{C} \) sets

<sup>18</sup> We reuse the notation \( \mathcal{F} \) for simplicity.

<!-- PDF page 73 -->

\( \mathsf{pk}_{P^*} = \mathsf{pk}^*_s \) and \( \mathsf{pk}_{B^*} = \overline{\mathsf{pk}}^*_s \). Moreover, \( \mathcal{C} \) embeds \( \mathsf{seed}_A = \mathsf{seed}^*_e \) and \( \mathsf{cpk}_A = \mathsf{cpk}^* \) into \( \pi^{\mathsf{Init}} \). When \( \pi^{\mathsf{Resp}} \) receives a valid pair \( (\mathsf{id}' = B^*, \mathsf{c}'_{\mathsf{seed}}) \), \( \mathcal{C} \) honestly decrypts \( \mathsf{c}'_{\mathsf{seed}} \) and outputs the corresponding \( \mathsf{seed}'_e \) to its challenger. Let \( (\mathsf{pk}'_e, \mathsf{sk}'_e) \leftarrow \mathsf{EKeyGen}_c(\mathsf{cpk}^*, \mathsf{seed}'_e) \) and \( \mathsf{pk}'_s \leftarrow \mathsf{ExtractPK}(\mathsf{cpk}^*, \mathsf{pk}'_e) \). Since \( \mathsf{CA}_{\mathsf{Verf}}(B^*, \mathsf{pk}'_s) = 1 \) and \( \mathsf{pk}_{B^*} = \overline{\mathsf{pk}}^*_s \), we conclude that \( \mathsf{pk}'_s = \overline{\mathsf{pk}}^*_s \). Therefore, if the \( \mathsf{BAD} \) event occurs and \( \mathcal{C} \) guesses correctly, then adversary \( \mathcal{C} \) wins the static public-key binding game. Hence, \( \Pr[\mathsf{BAD} : \text{Case 1}] \le N \cdot \mathsf{Adv}^{\text{SPK-Bind}}_{\text{AFS-KEM}}(\mathcal{C}) \).
- **Case 2:** If \( \mathsf{id} = \mathsf{id}' \) and \( \mathsf{c}_{\mathsf{seed}} \ne \mathsf{c}'_{\mathsf{seed}} \), we also construct an adversary \( \mathcal{C} \)<sup>19</sup> against the SPK-Bind security of AFS-KEM as follows. Adversary \( \mathcal{C} \) receives the challenge tuple \( (\mathsf{cpk}^*, \mathsf{seed}^*_e, \mathsf{pk}^*_s, \mathsf{sk}^*_s, \overline{\mathsf{pk}}^*_s, \overline{\mathsf{sk}}^*_s) \) and perfectly simulates Game \( G_3 \) for \( \mathcal{A} \), except that it sets \( \mathsf{pk}_{P^*} = \mathsf{pk}^*_s \). Moreover, \( \mathcal{C} \) embeds \( \mathsf{seed}_A = \mathsf{seed}^*_e \) and \( \mathsf{cpk}_A = \mathsf{cpk}^* \) into \( \pi^{\mathsf{Init}} \). When \( \pi^{\mathsf{Resp}} \) receives a valid pair \( (\mathsf{id}_{P^*}, \mathsf{c}'_{\mathsf{seed}}) \), \( \mathcal{C} \) honestly decrypts \( \mathsf{c}'_{\mathsf{seed}} \) and outputs the corresponding \( \mathsf{seed}'_e \) to its challenger. Let \( (\mathsf{pk}'_e, \mathsf{sk}'_e) \leftarrow \mathsf{EKeyGen}_c(\mathsf{cpk}^*, \mathsf{seed}'_e) \) and \( \mathsf{pk}'_s \leftarrow \mathsf{ExtractPK}(\mathsf{cpk}^*, \mathsf{pk}'_e) \). Since \( \mathsf{CA}_{\mathsf{Verf}}(\mathsf{id}_{P^*}, \mathsf{pk}'_s) = 1 \) and \( \mathsf{c}'_{\mathsf{seed}} \ne \mathsf{c}_{\mathsf{seed}} \), we have \( \mathsf{pk}'_s = \mathsf{pk}^*_s \) and \( \mathsf{seed}'_e \ne \mathsf{seed}^*_e \). Therefore, if the \( \mathsf{BAD} \) event occurs in this case, then \( \mathcal{C} \) also wins the static public-key binding game. Hence, \( \Pr[\mathsf{BAD} : \text{Case 2}] \le \mathsf{Adv}^{\text{SPK-Bind}}_{\text{AFS-KEM}}(\mathcal{C}) \).

Combining the two cases, we have

\[
\left\lvert \mathsf{Adv}^{G_3}(\mathcal{A}) - \mathsf{Adv}^{G_4}(\mathcal{A}) \right\rvert \le (N+1) \cdot \mathsf{Adv}^{\text{SPK-Bind}}_{\text{AFS-KEM}}(\mathcal{C}) .
\]

**Game \( G_5 \) (random \( \mathsf{K}_{\mathsf{SESSION}} \), \( \mathsf{K}^{A}_{\mathsf{ENC}} \)).** In this game, we replace the \( \mathsf{K}_{\mathsf{SESSION}} \), \( \mathsf{K}^{A}_{\mathsf{ENC}} \) in \( \pi, \pi' \) with independent uniformly random values. Define \( \mathsf{QUERY} \) as the event that \( \mathcal{A} \) queries \( \mathsf{G} \) on input \( K^{\mathsf{Test}} \), where \( K^{\mathsf{Test}} \) denotes the encapsulated key \( \mathsf{K}_A \) in sessions \( \pi \) and \( \pi' \). Then, \( G_4 \) and \( G_5 \) are identical unless the event \( \mathsf{QUERY} \) happens, and we have

\[
\left\lvert \mathsf{Adv}^{G_4}(\mathcal{A}) - \mathsf{Adv}^{G_5}(\mathcal{A}) \right\rvert \le \Pr[\mathsf{QUERY} : G_5] .
\]

At this point, the session key \( \mathsf{K}_{\mathsf{SESSION}} \) of the tested session \( \pi \) is uniformly random from the view of \( \mathcal{A} \), and there may be one accepted session (which must be the matching session) that uses the same session key \( \mathsf{K}_{\mathsf{SESSION}} \). Note that all session keys in other accepted sessions are independent of \( \mathsf{K}_{\mathsf{SESSION}} \). Since we do not allow the adversary to reveal the session key of the matching session of \( \pi \), we have

\[
\mathsf{Adv}^{G_5}(\mathcal{A}) = 0 .
\]

**Game \( G_6 \) (Randomized \( c^{P^*}_{\mathsf{seed}} \)).** In this game, we modify the computation of \( c^{P^*}_{\mathsf{seed}} = \mathsf{K}^{P^*}_{\mathsf{ENC}} \oplus \mathsf{seed}_{P^*} \) in \( \pi^{\mathsf{Init}} \) by replacing it with \( \hat{c}^{P^*}_{\mathsf{seed}} = \mathsf{K}^{P^*}_{\mathsf{ENC}} \oplus \hat{\mathsf{seed}}_{P^*} \), where \( \hat{\mathsf{seed}}_{P^*} \xleftarrow{\$} \{0,1\}^{\lambda} \) is sampled uniformly and independently of \( \mathsf{seed}_{P^*} \). Importantly, after Game \( G_4 \), the session \( \pi^{\mathsf{Resp}} \) accepts the session key if and only if it is the matching session of \( \pi^{\mathsf{Init}} \), otherwise \( \pi^{\mathsf{Resp}} \) aborts. Since \( \mathsf{K}^{P^*}_{\mathsf{ENC}} \) is uniformly random and independent of the adversary's view in Game \( G_5 \), the values \( \mathsf{K}^{P^*}_{\mathsf{ENC}} \oplus \mathsf{seed}_{P^*} \) and \( \mathsf{K}^{P^*}_{\mathsf{ENC}} \oplus \hat{\mathsf{seed}}_{P^*} \) are identically distributed from the adversary's view. Hence, games \( G_5 \) and \( G_6 \) are identical from the adversary's view, and therefore

\[
\Pr[\mathsf{QUERY} : G_5] = \Pr[\mathsf{QUERY} : G_6] .
\]

**Game \( G_7 \) (Random \( K^{\mathsf{Test}} \)).** In this game, we replace the KEM key \( K^{\mathsf{Test}} \) in \( \pi \) and \( \pi' \) with a uniformly random key. To bound \( \left\lvert \Pr[\mathsf{QUERY} : G_6] - \Pr[\mathsf{QUERY} : G_7] \right\rvert \), we can construct an IND-ECPA adversary \( \mathcal{B} \) against AFS-KEM. Specifically, \( \mathcal{B} \) receives \( (\mathsf{pk}^*_s, \mathsf{pk}^*_e, \mathsf{cpk}^*, \mathsf{sk}^*_s, \mathsf{ct}^*, \mathsf{K}^*_b) \) from its challenger. Adversary \( \mathcal{B} \) honestly simulates the view of \( \mathcal{A} \) as in \( G_6 \), except that it sets \( \mathsf{pk}^*_s \) as the public key of \( P^* \) and embeds \( \mathsf{cpk}^* \) and \( \mathsf{ct}^* \) into the sessions \( \pi \) and \( \pi' \), respectively. Moreover, \( \mathcal{B} \) uses \( \mathsf{K}^*_b \) as the KEM key \( K^{\mathsf{Test}} \) in both \( \pi \) and \( \pi' \). When \( b = 0 \), \( \mathcal{B} \) perfectly simulates game \( G_6 \), and when \( b = 1 \), \( \mathcal{B} \) perfectly simulates game \( G_7 \). That is, \( \Pr[\mathcal{B} \Rightarrow 1 : b = 0] = \Pr[\mathsf{QUERY} : G_6] \) and \( \Pr[\mathcal{B} \Rightarrow 1 : b = 1] = \Pr[\mathsf{QUERY} : G_7] \). Therefore, we have

\[
\left\lvert \Pr[\mathsf{QUERY} : G_6] - \Pr[\mathsf{QUERY} : G_7] \right\rvert \le 2\,\mathsf{Adv}^{\text{IND-ECPA}}_{\text{AFS-KEM}}(\mathcal{B}_3) .
\]

<sup>19</sup> We reuse the notation \( \mathcal{C} \) for simplicity.

<!-- PDF page 74 -->

**Analysis of \( \Pr[\mathsf{QUERY} : G_7] \).** Note that in this game the key \( K^{\mathsf{Test}} \) is independent of \( \mathsf{ct} \) and \( \mathsf{cpk} \) in session \( \pi \) and \( \pi' \), and is uniformly random from the adversary's view. It follows that

\[
\Pr[\mathsf{QUERY} : G_7] \le \frac{q_{\mathsf{G}}}{\lvert \mathcal{K} \rvert} .
\]

Combining all the bounds derived above completes the proof. \( \square \)

**Lemma 10.7 (QROM counterpart of Lemma 10.5).** With the notations and assumptions of the proof of Theorem 10.6, and with PRG modeled as a quantum-accessible random oracle \( \mathsf{G} \) to which the adversary makes at most \( q_{\mathsf{G}} \) (quantum) queries, there exist QPT adversaries \( \mathcal{B}_3 \), \( \mathcal{C} \), and \( \mathcal{D} \), running in time comparable to that of \( \mathcal{A} \), such that

\[
\begin{aligned}
\mathsf{Adv}^{\mathsf{FU}_3\text{-KS}}_{\mathsf{pUAKE}}(\mathcal{A}) &\le NS^2 \left( 2 \sqrt{(q_{\mathsf{G}} + 1) \left( 2\,\mathsf{Adv}^{\text{IND-ECPA}}_{\text{AFS-KEM}}(\mathcal{B}_3) + \frac{4 q_{\mathsf{G}}}{\lvert \mathcal{K} \rvert} \right)} + \beta \right), \\
\mathsf{Adv}^{\mathsf{FU}_4\text{-KS}}_{\mathsf{pUAKE}}(\mathcal{A}) &\le NS^2 \left( 2 \sqrt{(q_{\mathsf{G}} + 1) \left( 2\,\mathsf{Adv}^{\text{IND-ECPA}}_{\text{AFS-KEM}}(\mathcal{B}_3) + \frac{4 q_{\mathsf{G}}}{\lvert \mathcal{K} \rvert} \right)} + \beta \right),
\end{aligned}
\]

where \( \beta = 2S \cdot \mathsf{Adv}^{\text{Key-Coll}}_{\text{AFS-KEM}}(\mathcal{F}) + (N+1) \cdot \mathsf{Adv}^{\text{SPK-Bind}}_{\text{AFS-KEM}}(\mathcal{C}) + \delta \).

*Proof.* We also present a unified analysis for Case \( \mathsf{FU}_3 \) and Case \( \mathsf{FU}_4 \) by considering \( \mathsf{Adv}^{(\mathsf{FU}_3 \vee \mathsf{FU}_4)\text{-KS}}_{\mathsf{pUAKE}}(\mathcal{A}) \). It follows that \( \mathsf{Adv}^{\mathsf{FU}_3\text{-KS}}_{\mathsf{pUAKE}}(\mathcal{A}) \le \mathsf{Adv}^{(\mathsf{FU}_3 \vee \mathsf{FU}_4)\text{-KS}}_{\mathsf{pUAKE}}(\mathcal{A}) \) and \( \mathsf{Adv}^{\mathsf{FU}_4\text{-KS}}_{\mathsf{pUAKE}}(\mathcal{A}) \le \mathsf{Adv}^{(\mathsf{FU}_3 \vee \mathsf{FU}_4)\text{-KS}}_{\mathsf{pUAKE}}(\mathcal{A}) \).

**Game \( G_0 - G_4 \).** The games \( G_0 - G_4 \) are the same as the \( G_0 - G_4 \) in proof of Lemma 10.5. Notably, we use \( \pi \) and \( \pi' \) to denote the tested session and its (unique) \( \mathsf{FirstMatch} \) session, respectively. We further denote by \( \pi^{\mathsf{Init}} \) (resp. \( \pi^{\mathsf{Resp}} \)) the initiator (resp. responder) session among \( \pi \) and \( \pi' \). \( K^* \) denotes the encapsulated key \( \mathsf{K}_A \) shared by \( \pi \) and \( \pi' \).

**Game \( G_5 \) (Random \( \mathsf{K}_{\mathsf{SESSION}} \), \( \mathsf{K}^{A}_{\mathsf{ENC}} \)).** In this game, the random oracle \( \mathsf{G} \) accessed by \( \mathcal{A} \) is replaced by an oracle \( \mathsf{G}' \) where \( \mathsf{G}'(x) = \mathsf{G}(x) \) if \( x \ne K^* \), and \( \mathsf{G}'(K^*) = y^* \), where \( y^* \) is randomly sampled from the output space of the random oracle \( \mathsf{G} \). Notably, the challenger still uses \( \mathsf{G}(K^*) \) in \( \pi \) and \( \pi' \) to compute \( (\mathsf{K}_{\mathsf{SESSION}}, \mathsf{K}^{A}_{\mathsf{ENC}}) \).

Let \( z = (\mathsf{pk}^*, \mathsf{sk}^*, \mathsf{seed}^*, \mathsf{ct}^*, K^*) \) where \( (\mathsf{pk}^*, \mathsf{sk}^*) \xleftarrow{\$} \mathsf{SKeyGen}(1^{\lambda}) \), \( \mathsf{seed}^* \xleftarrow{\$} \{0,1\}^{\lambda} \), \( (\mathsf{pk}^*_e, \mathsf{sk}^*_e) \leftarrow \mathsf{EKeyGen}(\mathsf{pk}^*, \mathsf{seed}^*) \), \( \mathsf{cpk}^* \leftarrow \mathsf{CombPK}(\mathsf{pk}^*, \mathsf{pk}^*_e) \), and \( (\mathsf{ct}^*, K^*) \xleftarrow{\$} \mathsf{Encaps}_{\mathsf{AFS}}(\mathsf{cpk}^*) \). Let \( A^{\lvert O \rangle}_{G_i}(z) \) be an oracle algorithm that perfectly simulates the game \( G_i \) for \( \mathcal{A} \), except that it first uses the random oracle \( O \) to simulate the random oracle accessed by \( \mathcal{A} \). Moreover, \( A \) uses \( \mathsf{pk}^* \) as the long-term public key of \( \pi^{\mathsf{Init}}.\mathsf{actor} \), and embeds \( \mathsf{seed}^*, \mathsf{ct}^*, K^* \) into the sessions \( \pi^{\mathsf{Init}} \) and \( \pi^{\mathsf{Resp}} \), and finally returns 1 if \( \mathcal{A} \) wins the game. Thus, we have \( \mathsf{Adv}^{G_4}(\mathcal{A}) = \Pr[A^{\mathsf{G}}_{G_4}(z) \Rightarrow 1] \) and \( \mathsf{Adv}^{G_5}(\mathcal{A}) = \Pr[A^{\mathsf{G}'}_{G_4}(z) \Rightarrow 1] \).

Lemma 5.9 states that \( \left\lvert \Pr[A^{\mathsf{G}}_{G_4}(z) \Rightarrow 1] - \Pr[A^{\mathsf{G}'}_{G_4}(z) \Rightarrow 1] \right\rvert \le 2\sqrt{(q_G + 1)\Pr[\mathsf{FIND} : A^{\mathsf{G}' \backslash K^*}_{G_4}(z)]} \). Here \( \Pr[\mathsf{FIND} : A^{\mathsf{G}' \backslash K^*}_{G_4}(z)] \) denotes the probability that the oracle \( \mathcal{O}^{SC}_{K^*} \) ever outputs 1 during the execution of \( A^{\mathsf{G}' \backslash K^*}_{G_4}(z) \). Note that by definition we have \( \Pr[\mathsf{FIND} : A^{\mathsf{G}' \backslash K^*}_{G_4}(z)] = \Pr[\mathsf{FIND} : A^{\mathsf{G}' \backslash K^*}_{G_5}(z)] \), therefore

\[
\left\lvert \mathsf{Adv}^{G_4}(\mathcal{A}) - \mathsf{Adv}^{G_5}(\mathcal{A}) \right\rvert \le 2\sqrt{(q_G + 1)\Pr[\mathsf{FIND} : A^{\mathsf{G}' \backslash K^*}_{G_5}(z)]} .
\]

At this point, the session key \( \mathsf{K}_{\mathsf{SESSION}} \) of the tested session \( \pi \) is uniformly random from the view of \( \mathcal{A} \), and there may be one accepted session (which must be the matching session) that uses the same session key \( \mathsf{K}_{\mathsf{SESSION}} \). Note that all session keys in other accepted sessions are independent of \( \mathsf{K}_{\mathsf{SESSION}} \). Since we do not allow the adversary to reveal the session key of the matching session of \( \pi \), we have

\[
\mathsf{Adv}^{G_5}(\mathcal{A}) = 0 .
\]

It remains to analyze \( \Pr[\mathsf{FIND} : A^{\mathsf{G}' \backslash K^*}_{G_5}(z)] \).

**Game \( G_6 \).** This game is identical to \( G_5 \), except that the random oracle accessed by \( \mathcal{A} \) is replaced with \( \mathsf{G}' \setminus K^* \). By the definition of \( A \), we have

\[
\Pr[\mathsf{FIND} : A^{\mathsf{G}' \backslash K^*}_{G_5}(z)] = \Pr[\mathsf{FIND} : A^{\mathsf{G}' \backslash K^*}_{G_6}(z)] .
\]

<!-- PDF page 75 -->

**Game \( G_7 \) (Randomized \( c^{P^*}_{\mathsf{seed}} \)).** In this game, we modify the computation of \( c^{P^*}_{\mathsf{seed}} = \mathsf{K}^{P^*}_{\mathsf{ENC}} \oplus \mathsf{seed}_{P^*} \) in \( \pi^{\mathsf{Init}} \) by replacing it with \( \hat{c}^{P^*}_{\mathsf{seed}} = \mathsf{K}^{P^*}_{\mathsf{ENC}} \oplus \hat{\mathsf{seed}}_{P^*} \), where \( \hat{\mathsf{seed}}_{P^*} \xleftarrow{\$} \{0,1\}^{\lambda} \) is sampled uniformly and independently of \( \mathsf{seed}_{P^*} \). Importantly, after Game \( G_4 \), the session \( \pi^{\mathsf{Resp}} \) accepts the session key if and only if it is the matching session of \( \pi^{\mathsf{Init}} \), otherwise \( \pi^{\mathsf{Resp}} \) aborts. In particular, \( \pi^{\mathsf{Resp}} \) need not recover the seed from the received value \( c^{P^*}_{\mathsf{seed}} \) in order to decide whether to accept or abort.

Since \( \mathsf{K}^{P^*}_{\mathsf{ENC}} \) is derived from the hidden value \( \mathsf{G}(K^*) \), while \( \mathcal{A} \) only has access to \( \mathsf{G}' \setminus K^* \), the key \( \mathsf{K}^{P^*}_{\mathsf{ENC}} \) is uniformly random and independent of the adversary's view in the execution of \( A^{\mathsf{G}' \backslash K^*}_{G_6}(z) \). Therefore, the values \( \mathsf{K}^{P^*}_{\mathsf{ENC}} \oplus \mathsf{seed}_{P^*} \) and \( \mathsf{K}^{P^*}_{\mathsf{ENC}} \oplus \hat{\mathsf{seed}}_{P^*} \) are identically distributed from the adversary's view. Hence, the executions \( A^{\mathsf{G}' \backslash K^*}_{G_6}(z) \) and \( A^{\mathsf{G}' \backslash K^*}_{G_7}(z) \) induce identical distributions on all variables relevant to the event \( \mathsf{FIND} \). Therefore,

\[
\Pr[\mathsf{FIND} : A^{\mathsf{G}' \backslash K^*}_{G_6}(z)] = \Pr[\mathsf{FIND} : A^{\mathsf{G}' \backslash K^*}_{G_7}(z)] .
\]

**Game \( G_8 \) (Random \( K^* \)).** Game \( G_8 \) is identical to Game \( G_7 \), except that the KEM key \( K^* \) used in sessions \( \pi \) and \( \pi' \) is replaced by a uniformly random key \( \hat{K}^* \), and the random oracle \( \mathsf{G}' \setminus K^* \) that the adversary accessed is replaced with \( \mathsf{G}' \setminus \hat{K}^* \).

Let \( \hat{z} = (\mathsf{pk}^*, \mathsf{sk}^*, \mathsf{seed}^*, \mathsf{ct}^*, \hat{K}^*) \). To bound \( \left\lvert \Pr[\mathsf{FIND} : A^{\mathsf{G}' \backslash K^*}_{G_7}(z)] - \Pr[\mathsf{FIND} : A^{\mathsf{G}' \backslash \hat{K}^*}_{G_8}(\hat{z})] \right\rvert \), we construct an IND-ECPA adversary \( \mathcal{B} \) against AFS-KEM as follows. Specifically, \( \mathcal{B} \) receives \( (\mathsf{pk}^*_s, \mathsf{pk}^*_e, \mathsf{cpk}^*, \mathsf{sk}^*_s, \mathsf{ct}^*, \mathsf{K}^*_b) \) from its challenger. Adversary \( \mathcal{B} \) honestly simulates the view of \( \mathcal{A} \) as \( A^{\mathsf{G}' \backslash K^*}_{G_7}(z) \), except that it sets \( \mathsf{pk}^*_s \) as the public key of \( P^* \) and embeds \( \mathsf{cpk}^* \) and \( \mathsf{ct}^* \) into sessions \( \pi \) and \( \pi' \), respectively. Moreover, \( \mathcal{B} \) uses \( \mathsf{K}^*_b \) as the KEM key \( K \) in both \( \pi \) and \( \pi' \), it samples a quantum random oracle \( \mathsf{G}' \) and uses the oracle \( \mathsf{G}' \setminus \mathsf{K}^*_b \) to answer adversary (quantum) RO queries. If the \( \mathsf{FIND} \) event occurs, \( \mathcal{B} \) returns 1. When \( b = 0 \), adversary \( \mathcal{D} \) perfectly simulates Game for \( \mathcal{A} \) as \( A^{\mathsf{G}' \backslash K^*}_{G_7}(z) \), whereas when \( b = 1 \), it perfectly simulates Game as \( A^{\mathsf{G}' \backslash K^*}_{G_7}(z) \). That is \( \Pr[\mathcal{D} \Rightarrow 1 : b = 0] = \Pr[\mathsf{FIND} : A^{\mathsf{G}' \backslash K^*}_{G_7}(z)] \) and \( \Pr[\mathcal{D} \Rightarrow 1 : b = 1] = \Pr[\mathsf{FIND} : A^{\mathsf{G}' \backslash K^*}_{G_8}(\hat{z})] \). Therefore,

\[
\left\lvert \Pr[\mathsf{FIND} : A^{\mathsf{G}' \backslash K^*}_{G_7}(z)] - \Pr[\mathsf{FIND} : A^{\mathsf{G}' \backslash \hat{K}^*}_{G_8}(\hat{z})] \right\rvert \le 2\,\mathsf{Adv}^{\text{IND-ECPA}}_{\text{AFS-KEM}}(\mathcal{B}) .
\]

**Analysis of \( \Pr[\mathsf{FIND} : A^{\mathsf{G}' \backslash \hat{K}^*}_{G_8}(\hat{z})] \).** Recall that \( \hat{z} = (\mathsf{pk}^*, \mathsf{sk}^*, \mathsf{seed}^*, \mathsf{ct}^*, \hat{K}^*) \), and that \( A^{\mathsf{G}' \backslash \hat{K}^*}_{G_8}(\hat{z}) \) still uses the value \( \mathsf{G}(\hat{K}^*) \) to derive \( \mathsf{K}_{\mathsf{SESSION}} \) and \( \mathsf{K}^{A}_{\mathsf{ENC}} \) for the sessions \( \pi \) and \( \pi' \), while the adversary \( \mathcal{A} \) does not access \( \mathsf{G} \). Therefore, we define an algorithm \( \hat{A}^{\mathsf{G}' \backslash \hat{K}^*}_{G_8}(\mathsf{pk}^*, \mathsf{sk}^*, \mathsf{seed}^*, \mathsf{ct}^*) \) that is identical to \( A^{\mathsf{G}' \backslash \hat{K}^*}_{G_8}(\hat{z}) \), except that it samples \( \mathsf{K}_{\mathsf{SESSION}} \) and \( \mathsf{K}^{A}_{\mathsf{ENC}} \) uniformly at random for \( \pi \) and \( \pi' \) (instead of computing them via \( \mathsf{G}(\hat{K}^*) \)). It is immediate that \( \hat{A}^{\mathsf{G}' \backslash \hat{K}^*}_{G_8}(\mathsf{pk}^*, \mathsf{sk}^*, \mathsf{seed}^*) \) and \( A^{\mathsf{G}' \backslash \hat{K}^*}_{G_8}(\hat{z}) \) induce identical views for \( \mathcal{A} \). Hence, \( \Pr[\mathsf{FIND} : A^{\mathsf{G}' \backslash \hat{K}^*}_{G_8}(\hat{z})] = \Pr[\mathsf{FIND} : \hat{A}^{\mathsf{G}' \backslash \hat{K}^*}_{G_8}(\mathsf{pk}^*, \mathsf{sk}^*, \mathsf{seed}^*, \mathsf{ct}^*)] \).

Note that the test key \( \hat{K}^* \) is independent of \( \mathsf{pk}^*, \mathsf{sk}^*, \mathsf{seed}^* \), and is uniformly random from the adversary's view. By Lemma 5.10, it follows that

\[
\Pr[\mathsf{FIND} : \hat{A}^{\mathsf{G}' \backslash \hat{K}^*}_{G_8}(\mathsf{pk}^*, \mathsf{sk}^*, \mathsf{seed}^*, \mathsf{ct}^*)] \le \frac{4 q_{\mathsf{G}}}{\lvert \mathcal{K} \rvert} .
\]

Combining all the bounds derived above completes the proof. \( \square \)

### 10.4 Init-Explicit Authentication Analysis for pUAKE

**Theorem 10.8.** Let there be at most \( N \) parties and at most \( S \) sessions activated in the \( \mathsf{Init}\text{-}\mathsf{EA} \) game. Suppose that the underlying AFS-KEM is \( \delta \)-correct, \( \gamma \)-spreadness, and satisfies perfect ExtractPK-correctness and ephemeral-key-generation equivalence. Then, for any polynomial-time adversary \( \mathcal{A} \) attacking the Init-EA security of pUAKE, there exist polynomial-time adversaries \( \mathcal{B}, \mathcal{C}, \mathcal{D} \), and \( \mathcal{Z} \), constructed below and running times are about that of \( \mathcal{A} \), such that

\[
\begin{aligned}
\mathsf{Adv}^{\text{Init-EA}}_{\mathsf{pUAKE}}(\mathcal{A}) &\le \frac{N^2}{2^{k_1}} + \frac{S^2}{2^{k_2}} + \frac{S^2}{2^{\gamma}} \\
&\quad + NS \left( \begin{array}{l} 2\,\mathsf{Adv}^{\text{IND-LCK-SCCA}}_{\text{AFS-KEM}}(\mathcal{B}) + \mathsf{Adv}^{\text{IND-PRG}}_{\text{PRG}}(\mathcal{Z}) + S\delta \\ + (N+1)S \cdot \mathsf{Adv}^{\text{SPK-Bind}}_{\text{AFS-KEM}}(\mathcal{C}) + \mathsf{Adv}^{\text{RSPK-Bind}}_{\text{AFS-KEM}}(\mathcal{D}) \end{array} \right),
\end{aligned}
\]

<!-- PDF page 76 -->

where \( k_1 \) and \( k_2 \) are the min-entropy bounds on the honest static and combined public keys of AFS-KEM, respectively.

*Proof.* First, we assume that all honest initiators have distinct long-term public keys, and that all honest initiator sessions compute distinct \( \mathsf{cpk}_A \). Moreover, we assume that every responder session that receives an honest \( \mathsf{cpk}_A \) from some honest initiator session computes a distinct \( \mathsf{ct}_A \). Since the min-entropy of the public key \( \mathsf{pk}_A \) is at least \( k_1 \), the honestly combined public key \( \mathsf{cpk}_A \) has min-entropy at least \( k_2 \), and the ciphertexts of AFS-KEM satisfy \( \gamma \)-spreadness, this will add \( \frac{N^2}{2^{k_1}} + \frac{S^2}{2^{k_2}} + \frac{S^2}{2^{\gamma}} \) to the final bound. Under these assumptions, it is impossible for a session to have more than one \( \mathsf{FirstMatch} \) or \( \mathsf{Match} \) session. We assume the adversary outputs a \( \pi \) that satisfies \( \mathsf{MalAcc}_{\mathsf{Resp}}(\pi) = \mathsf{true} \). otherwise, the adversary trivially loses the game.

**Game \( G_0 \).** This game corresponds to the original game with the above assumption for \( \mathsf{Adv}^{\text{Init-EA}}_{\mathsf{pUAKE}}(\mathcal{A}) \), that is,

\[
\mathsf{Adv}^{\text{Init-EA}}_{\mathsf{pUAKE}}(\mathcal{A}) = \mathsf{Adv}^{G_0}(\mathcal{A}) .
\]

**Game \( G_1 \) (Guessing \( \pi.\mathsf{peer} \), \( \pi \)).** In this game, we guess the session \( \pi \) output by the adversary and its \( \pi.\mathsf{peer} \), and abort if the guess is incorrect. Formally, we sample \( P^* \) uniformly from the \( N \) parties, and sample one session instance \( \pi \) uniformly from at most \( S \) sessions. If the guess is incorrect (i.e., \( P^* \ne \pi.\mathsf{peer} \) or \( \pi \ne \pi \)), where \( \pi \) is the session output by the adversary, the game is aborted. The probability of guessing correctly is \( 1/(NS) \); therefore,

\[
\mathsf{Adv}^{G_0}(\mathcal{A}) \le NS \cdot \mathsf{Adv}^{G_1}(\mathcal{A}) .
\]

**Game \( G_2 \) (New win condition).** In this game, we change the condition for the adversary to win. An instance of \( G_2 \) is won by the adversary \( \mathcal{A} \) if and only if \( \pi \) accepts where \( \mathsf{MalAcc}_{\mathsf{Resp}}(\pi) = \mathsf{true} \). We stop the game at the moment when \( \pi \) accepts. Note that in \( G_2 \), \( P^* \) remains uncorrupted. For \( G_1 \) to be won, any instance of \( G_1 \) needs to satisfy the win conditions of \( G_2 \). Thus, we have

\[
\mathsf{Adv}^{G_1}(\mathcal{A}) \le \mathsf{Adv}^{G_2}(\mathcal{A}) .
\]

**Game \( G_3 \) (Random \( \mathsf{K}_A \)).** In this game, we replace the KEM key \( \mathsf{K}_A \) in the session \( \pi \) with an independently uniform key \( \tilde{k} \xleftarrow{\$} \mathcal{K} \). If the unique \( \mathsf{FirstMatch} \) session \( \pi' \) of \( \pi \) exists, we also replace the \( \mathsf{K}_A \) in \( \pi' \) with the same key \( \tilde{k} \xleftarrow{\$} \mathcal{K} \). To study the difference in advantage between \( G_2 \) and \( G_3 \), we use the same argument as in Game \( G_2 \) in Lemma 10.4 for the case of \( \mathsf{FU}_2 \). This argument shows that we can construct an adversary \( \mathcal{B} \) against the IND-LCK-SCCA security of AFS-KEM such that

\[
\left\lvert \mathsf{Adv}^{G_2}(\mathcal{A}) - \mathsf{Adv}^{G_3}(\mathcal{A}) \right\rvert \le 2\,\mathsf{Adv}^{\text{IND-LCK-SCCA}}_{\text{AFS-KEM}}(\mathcal{B}) + S\delta .
\]

**Game \( G_4 \) (Random \( \mathsf{K}_{\mathsf{SESSION}} \), \( \mathsf{K}^{A}_{\mathsf{ENC}} \)).** In this game, we replace the keys \( \mathsf{K}_{\mathsf{SESSION}} \) and \( \mathsf{K}^{A}_{\mathsf{ENC}} \) in \( \pi \) with independently sampled uniform keys \( \hat{\mathsf{K}}_{\mathsf{SESSION}} \) and \( \hat{\mathsf{K}}^{A}_{\mathsf{ENC}} \). If the unique \( \mathsf{FirstMatch} \) session \( \pi' \) of \( \pi \) exists, we also replace the \( \mathsf{K}_{\mathsf{SESSION}} \) and \( \mathsf{K}^{A}_{\mathsf{ENC}} \) in \( \pi' \) with the same keys \( \hat{\mathsf{K}}_{\mathsf{SESSION}} \) and \( \hat{\mathsf{K}}^{A}_{\mathsf{ENC}} \). To study the difference in advantage between \( G_3 \) and \( G_4 \), we use the same argument as in Game \( G_3 \) in Lemma 10.4 for the case of \( \mathsf{FU}_2 \). Thus, we can construct an adversary \( \mathcal{Z} \) against the IND-PRG security of the PRG such that

\[
\left\lvert \mathsf{Adv}^{G_3}(\mathcal{A}) - \mathsf{Adv}^{G_4}(\mathcal{A}) \right\rvert \le \mathsf{Adv}^{\text{IND-PRG}}_{\text{PRG}}(\mathcal{Z}) .
\]

**Game \( G_5 \) (Matching session).** In this game, we define the event that the matching session \( \pi^{\mathsf{Match}} \) of the test session \( \pi \) does not exist as the \( \mathsf{BAD} \) event, and abort if \( \mathsf{BAD} \) occurs. Note that the adversary can win only if \( \mathsf{BAD} \) occurs and Game \( G_5 \) aborts whenever \( \mathsf{BAD} \) occurs, we have

\[
\mathsf{Adv}^{G_5}(\mathcal{A}) = 0 .
\]

It is evident that \( \left\lvert \mathsf{Adv}^{G_4}(\mathcal{A}) - \mathsf{Adv}^{G_5}(\mathcal{A}) \right\rvert \le \Pr[\mathsf{BAD} : G_4] \). Next, we analyze \( \Pr[\mathsf{BAD} : G_4] \). In Game \( G_4 \), the key \( \mathsf{K}^{A}_{\mathsf{ENC}} \) of the test session \( \pi \) is uniformly random from the adversary's view. Moreover,

<!-- PDF page 77 -->

if there exists a \( \mathsf{FirstMatch} \) session of \( \pi \), denoted by \( \pi' \), then \( \pi' \) uses the same encryption key \( \mathsf{K}^{A}_{\mathsf{ENC}} \). We analyze the event \( \mathsf{BAD} \) by considering the following cases.

**Case 1:** \( \pi' \) does not exist. Since the session \( \pi \) accepts without any \( \mathsf{FirstMatch} \) session, the key \( \mathsf{K}^{A}_{\mathsf{ENC}} \) is never used in any other session. Therefore, \( \mathsf{seed}'_A = \mathsf{K}^{A}_{\mathsf{ENC}} \oplus \mathsf{c}^{A}_{\mathsf{seed}} \) in \( \pi \) is uniformly random from the adversary's view. In this case, we can construct an adversary \( \mathcal{D} \) against the RSPK-Bind security of AFS-KEM as follows. Specifically, \( \mathcal{D} \) receives \( (\mathsf{pk}^*_s, \mathsf{sk}^*_s) \) and perfectly simulates the game for \( \mathcal{A} \) as in \( G_4 \), except that it sets \( \mathsf{pk}_{P^*} = \mathsf{pk}^*_s \) and outputs the composite key \( \mathsf{cpk}_A \) in session \( \pi \) to its challenger. After \( \mathcal{D} \) receives \( \mathsf{seed}_e \) from its challenger, it defines \( \mathsf{K}^{A}_{\mathsf{ENC}} = \mathsf{seed}_e \oplus \mathsf{c}^{A}_{\mathsf{seed}} \) in session \( \pi \), where \( \mathsf{c}^{A}_{\mathsf{seed}} \) is received in \( \pi \). Let \( (\mathsf{pk}'_e, \mathsf{sk}'_e) = \mathsf{EKeyGen}_c(\mathsf{cpk}_A, \mathsf{seed}_e) \) and \( \mathsf{pk}'_s = \mathsf{ExtractPK}(\mathsf{cpk}_A, \mathsf{pk}'_e) \). Since \( \mathsf{CA}_{\mathsf{Verf}}(\mathsf{id}_{P^*}, \mathsf{pk}'_s) = 1 \) and \( \mathsf{pk}_{P^*} = \mathsf{pk}^*_s \), we have \( \mathsf{pk}'_s = \mathsf{pk}^*_s \) by the security of CA. Therefore, if the \( \mathsf{BAD} \) event occurs in this case, then \( \mathcal{D} \) wins the RSPK-Bind game. Hence, \( \Pr[\mathsf{BAD} : \text{Case 1}] \le \mathsf{Adv}^{\text{RSPK-Bind}}_{\text{AFS-KEM}}(\mathcal{D}) \).

**Case 2:** \( \pi' \) exists. In this case, the session \( \pi' \) must accept. The \( \mathsf{BAD} \) event implies that the adversary has tampered with the third message sent by \( \pi' \). Let \( (\mathsf{id}', \mathsf{c}'_{\mathsf{seed}}) \) be the message sent by \( \pi' \), and let \( (\mathsf{id}_{P^*}, \mathsf{c}_{\mathsf{seed}}) \) be the message received by \( \pi \), where \( (\mathsf{id}', \mathsf{c}'_{\mathsf{seed}}) \ne (\mathsf{id}_{P^*}, \mathsf{c}_{\mathsf{seed}}) \). We further distinguish the following subcases.

- **Case 2.a:** If \( \mathsf{id}_{P^*} \ne \mathsf{id}' \), we construct an adversary \( \mathcal{C} \) against the SPK-Bind security of AFS-KEM as follows. \( \mathcal{C} \) receives the challenge tuple \( (\mathsf{cpk}^*, \mathsf{seed}^*_e, \mathsf{pk}^*_s, \mathsf{sk}^*_s, \overline{\mathsf{pk}}^*_s, \overline{\mathsf{sk}}^*_s) \) and perfectly simulates Game \( G_4 \) for \( \mathcal{A} \), except that it first samples \( B^* \) uniformly from among the \( N \) parties and \( \pi' \) uniformly from among the \( S \) sessions, aborting if \( B^* \ne \mathsf{id}' \) or \( \pi' \ne \pi^{\mathsf{FirstMatch}} \). Thus, \( \mathcal{C} \) guesses correctly with probability \( 1/(NS) \). Then \( \mathcal{C} \) sets \( \mathsf{pk}_{B^*} = \mathsf{pk}^*_s \) and \( \mathsf{pk}_{P^*} = \overline{\mathsf{pk}}^*_s \). Moreover, \( \mathcal{C} \) embeds \( \mathsf{seed}_A = \mathsf{seed}^*_e \) and \( \mathsf{cpk}_A = \mathsf{cpk}^* \) into \( \pi' \). When \( \pi \) receives a valid pair \( (\mathsf{id}_{P^*}, \mathsf{c}_{\mathsf{seed}}) \), \( \mathcal{C} \) honestly decrypts \( \mathsf{c}_{\mathsf{seed}} \) and outputs the corresponding \( \mathsf{seed}_e \) to its challenger. Let \( (\mathsf{pk}'_e, \mathsf{sk}'_e) \leftarrow \mathsf{EKeyGen}_c(\mathsf{cpk}^*, \mathsf{seed}_e) \) and \( \mathsf{pk}'_s \leftarrow \mathsf{ExtractPK}(\mathsf{cpk}^*, \mathsf{pk}'_e) \). Since \( \mathsf{CA}_{\mathsf{Verf}}(\mathsf{id}_{P^*}, \mathsf{pk}'_s) = 1 \) and \( \mathsf{pk}_{P^*} = \overline{\mathsf{pk}}^*_s \), we have \( \mathsf{pk}'_s = \overline{\mathsf{pk}}^*_s \) by the security of CA. Therefore, if the \( \mathsf{BAD} \) event occurs in this case and \( \mathcal{C} \) guesses correctly, then \( \mathcal{C} \) wins its static public-key binding game. Hence, \( \Pr[\mathsf{BAD} : \text{Case 2.a}] \le NS \cdot \mathsf{Adv}^{\text{SPK-Bind}}_{\text{AFS-KEM}}(\mathcal{C}) \).
- **Case 2.b:** If \( \mathsf{id}_{P^*} = \mathsf{id}' \) and \( \mathsf{c}_{\mathsf{seed}} \ne \mathsf{c}'_{\mathsf{seed}} \), we also construct an adversary \( \mathcal{C} \)<sup>20</sup> against the SPK-Bind security of AFS-KEM as follows. \( \mathcal{C} \) receives the challenge tuple \( (\mathsf{cpk}^*, \mathsf{seed}^*_e, \mathsf{pk}^*_s, \mathsf{sk}^*_s, \overline{\mathsf{pk}}^*_s, \overline{\mathsf{sk}}^*_s) \) and perfectly simulates Game \( G_4 \) for \( \mathcal{A} \), except that it first samples \( \pi' \) uniformly from among the \( S \) sessions, aborting if \( \pi' \ne \pi^{\mathsf{FirstMatch}} \). Thus, \( \mathcal{C} \) guesses correctly with probability \( 1/S \). It then sets \( \mathsf{pk}_{P^*} = \mathsf{pk}^*_s \). Moreover, \( \mathcal{C} \) embeds \( \mathsf{seed}_A = \mathsf{seed}^*_e \) and \( \mathsf{cpk}_A = \mathsf{cpk}^* \) into \( \pi' \). When \( \pi \) receives a valid pair \( (\mathsf{id}_{P^*}, \mathsf{c}_{\mathsf{seed}}) \), \( \mathcal{C} \) honestly decrypts \( \mathsf{c}_{\mathsf{seed}} \) and outputs the corresponding \( \mathsf{seed}_e \) to its challenger. Let \( (\mathsf{pk}'_e, \mathsf{sk}'_e) \leftarrow \mathsf{EKeyGen}_c(\mathsf{cpk}^*, \mathsf{seed}_e) \) and \( \mathsf{pk}'_s \leftarrow \mathsf{ExtractPK}(\mathsf{cpk}^*, \mathsf{pk}'_e) \). Since \( \mathsf{CA}_{\mathsf{Verf}}(\mathsf{id}_{P^*}, \mathsf{pk}'_s) = 1 \) and \( \mathsf{c}_{\mathsf{seed}} \ne \mathsf{c}'_{\mathsf{seed}} \), we have \( \mathsf{pk}'_s = \mathsf{pk}^*_s \) and \( \mathsf{seed}_e \ne \mathsf{seed}^*_e \). Therefore, if the \( \mathsf{BAD} \) event occurs in this case and \( \mathcal{C} \) guesses correctly, then \( \mathcal{C} \) also wins the static public-key binding game. Hence, \( \Pr[\mathsf{BAD} : \text{Case 2.b}] \le S \cdot \mathsf{Adv}^{\text{SPK-Bind}}_{\text{AFS-KEM}}(\mathcal{C}) \).

Combining all the cases above, we conclude that

\[
\left\lvert \mathsf{Adv}^{G_4}(\mathcal{A}) - \mathsf{Adv}^{G_5}(\mathcal{A}) \right\rvert \le (N+1)S \cdot \mathsf{Adv}^{\text{SPK-Bind}}_{\text{AFS-KEM}}(\mathcal{C}) + \mathsf{Adv}^{\text{RSPK-Bind}}_{\text{AFS-KEM}}(\mathcal{D}) .
\]

Combining all the bounds derived above completes the proof. \( \square \)

## 11 Full Security Analysis for pMAKE

### 11.1 Key Secrecy of the pMAKE protocols.

**Theorem 9.3 (\( \mathsf{F}_{\mathsf{pMAKE}} \)-Key Secrecy of pMAKE in the ROM and QROM).** Let there be at most \( N \) parties and at most \( S \) sessions activated in the \( \mathsf{F}_{\mathsf{pMAKE}} \)-KS game. Suppose that the underlying AFS-KEM is \( \delta \)-correct, satisfies \( \gamma \)-spreadness, and satisfies perfect ExtractPK-correctness and ephemeral-key-generation equivalence. We model the PRF as a random oracle \( \mathsf{G} \), to which the adversary makes at most \( q_{\mathsf{G}} \) queries. Then, for any PPT adversary \( \mathcal{A} \) attacking the \( \mathsf{F}_{\mathsf{pMAKE}} \)-KS security of pMAKE, there

<sup>20</sup> We reuse the notation \( \mathcal{C} \) for simplicity.

<!-- PDF page 78 -->

exist PPT adversaries \(\mathcal{B}_1, \mathcal{B}_2, \mathcal{B}_3, \mathcal{C}, \mathcal{D}, \mathcal{F}\), and \(\mathcal{Z}\), constructed below and running in time comparable to that of \(\mathcal{A}\), such that

\[
\begin{aligned}
\mathsf{Adv}^{\mathsf{F}_{\mathsf{pMAKE}}\text{-}\mathsf{KS}}_{\mathsf{pMAKE}}(\mathcal{A}) \le{}& \frac{N^2}{2^{k_1}} + \frac{S^2}{2^{k_2}} + \frac{S^2}{2^{\gamma}} \\
&+ NS \left(\begin{array}{l}
4\,\mathsf{Adv}^{\mathsf{IND}\text{-}\mathsf{LCK}\text{-}\mathsf{SCCA}}_{\mathsf{AFS}\text{-}\mathsf{KEM}}(\mathcal{B}_3) + 2(S+1)\,\mathsf{Adv}^{\mathsf{dual}\text{-}\mathsf{PRF}}_{\mathsf{PRF}}(\mathcal{Z}) \\
\qquad + 4(2NS+1)\,\mathsf{Adv}^{\mathsf{RSPK}\text{-}\mathsf{Bind}}_{\mathsf{AFS}\text{-}\mathsf{KEM}}(\mathcal{D}) \\
\qquad + S \left(\begin{array}{l}
4\,\mathsf{Adv}^{\mathsf{IND}\text{-}\mathsf{SCCA}}_{\mathsf{AFS}\text{-}\mathsf{KEM}}(\mathcal{B}_1) + 8\,\mathsf{Adv}^{\mathsf{IND}\text{-}\mathsf{ECPA}}_{\mathsf{AFS}\text{-}\mathsf{KEM}}(\mathcal{B}_2) \\
\qquad + 8(S+1)\,\mathsf{Adv}^{\mathsf{Key}\text{-}\mathsf{Coll}}_{\mathsf{AFS}\text{-}\mathsf{KEM}}(\mathcal{F}) + \dfrac{4q_{\mathsf{G}}}{\lvert\mathcal{K}\rvert} + 16\delta \\
\qquad + (8N^2 + 29N + 20)\,\mathsf{Adv}^{\mathsf{SPK}\text{-}\mathsf{Bind}}_{\mathsf{AFS}\text{-}\mathsf{KEM}}(\mathcal{C})
\end{array}\right)
\end{array}\right) .
\end{aligned}
\]

If we model PRF as a quantum-accessible random oracle \(\mathsf{G}\), to which the adversary makes at most \(q_{\mathsf{G}}\) quantum queries, then, for any QPT adversary \(\mathcal{A}\) attacking the \(\mathsf{F}_{\mathsf{pMAKE}}\)-KS security of pMAKE, there exist QPT adversaries \(\mathcal{B}_1, \mathcal{B}_2, \mathcal{B}_3, \mathcal{C}, \mathcal{D}, \mathcal{F}\), and \(\mathcal{Z}\), running in time comparable to that of \(\mathcal{A}\), such that

\[
\begin{aligned}
\mathsf{Adv}^{\mathsf{F}_{\mathsf{pMAKE}}\text{-}\mathsf{KS}}_{\mathsf{pMAKE}}(\mathcal{A}) \le{}& \frac{N^2}{2^{k_1}} + \frac{S^2}{2^{k_2}} + \frac{S^2}{2^{\gamma}} \\
&+ NS \left(\begin{array}{l}
4\,\mathsf{Adv}^{\mathsf{IND}\text{-}\mathsf{LCK}\text{-}\mathsf{SCCA}}_{\mathsf{AFS}\text{-}\mathsf{KEM}}(\mathcal{B}_3) + 2(S+1)\,\mathsf{Adv}^{\mathsf{dual}\text{-}\mathsf{PRF}}_{\mathsf{PRF}}(\mathcal{Z}) + 4\,\mathsf{Adv}^{\mathsf{RSPK}\text{-}\mathsf{Bind}}_{\mathsf{AFS}\text{-}\mathsf{KEM}}(\mathcal{D}) \\
\quad + S \left(\begin{array}{l}
4\,\mathsf{Adv}^{\mathsf{IND}\text{-}\mathsf{SCCA}}_{\mathsf{AFS}\text{-}\mathsf{KEM}}(\mathcal{B}_1) + 8(S+1)\,\mathsf{Adv}^{\mathsf{Key}\text{-}\mathsf{Coll}}_{\mathsf{AFS}\text{-}\mathsf{KEM}}(\mathcal{F}) \\
\quad + (5N+4)\,\mathsf{Adv}^{\mathsf{SPK}\text{-}\mathsf{Bind}}_{\mathsf{AFS}\text{-}\mathsf{KEM}}(\mathcal{C}) + 16\delta
\end{array}\right)
\end{array}\right) \\
&+ 4NS^2 \left( 2\sqrt{(q_{\mathsf{G}}+1)\left(2\,\mathsf{Adv}^{\mathsf{IND}\text{-}\mathsf{ECPA}}_{\mathsf{AFS}\text{-}\mathsf{KEM}}(\mathcal{B}_2) + \frac{4q_{\mathsf{G}}}{\lvert\mathcal{K}\rvert} + \beta\right)} + \beta \right) ,
\end{aligned}
\]

where \(\beta = N \cdot \mathsf{Adv}^{\mathsf{RSPK}\text{-}\mathsf{Bind}}_{\mathsf{AFS}\text{-}\mathsf{KEM}}(\mathcal{D}) + (N+1)(N+2) \cdot \mathsf{Adv}^{\mathsf{SPK}\text{-}\mathsf{Bind}}_{\mathsf{AFS}\text{-}\mathsf{KEM}}(\mathcal{C})\). Here \(k_1\) and \(k_2\) are the min-entropy bounds on the honest static and combined public keys of AFS-KEM, respectively. Furthermore, \(\lvert\mathcal{K}\rvert\) denotes the cardinality of the AFS-KEM encapsulated key space.

*Proof.* First, we assume that all honest users have distinct long-term public keys, and that all honest sessions compute distinct combined public keys \(\mathsf{cpk}\), including \(\mathsf{cpk}_A\) for initiator sessions and \(\mathsf{cpk}_B\) for responder sessions. Moreover, we assume that every honest responder session that receives an honestly generated \(\mathsf{cpk}_A\) from some honest initiator session computes a distinct ciphertext \(\mathsf{ct}_A\). Similarly, we assume that every honest initiator session that receives an honestly generated \(\mathsf{cpk}_B\) from some honest responder session computes a distinct ciphertext \(\mathsf{ct}_B\).

Since the long-term public keys have min-entropy at least \(k_1\), the combined public keys generated honestly from a fixed long-term public key have min-entropy at least \(k_2\)<sup>21</sup>, and the ciphertexts of AFS-KEM satisfy \(\gamma\)-spreadness, these assumptions contribute an additive term \(\frac{N^2}{2^{k_1}} + \frac{S^2}{2^{k_2}} + \frac{S^2}{2^{\gamma}}\) to the final security bound. Notably, under these assumptions, no session can have more than one PartialMatch session or more than one Match session.

We assume that the tested session satisfies \(\mathsf{F}_{\mathsf{pMAKE}}\) throughout the experiment; otherwise, the adversary loses the indistinguishability game. To bound \(\mathsf{Adv}^{\mathsf{F}_{\mathsf{pMAKE}}\text{-}\mathsf{KS}}_{\mathsf{pMAKE}}(\mathcal{A})\), we partition the winning event into six cases according to \(\mathsf{F}_{\mathsf{pMAKE}} = \bigvee_{i=1}^{6} \mathsf{FM}_i\) (Definition 9.2), which yields

\[
\mathsf{Adv}^{\mathsf{F}_{\mathsf{pMAKE}}\text{-}\mathsf{KS}}_{\mathsf{pMAKE}}(\mathcal{A}) \le \sum_{i=1}^{6} \mathsf{Adv}^{\mathsf{FM}_i\text{-}\mathsf{KS}}_{\mathsf{pMAKE}}(\mathcal{A}) \, .
\]

We now give security reductions for each subcase \(\mathsf{Adv}^{\mathsf{FM}_i\text{-}\mathsf{KS}}_{\mathsf{pMAKE}}(\mathcal{A})\) with \(i \in \{1, 2, 3, 4, 5, 6\}\), where throughout we assume that the tested session satisfies \(\mathsf{FM}_i\) (otherwise the adversary trivially loses the corresponding game). The corresponding reductions are stated in Lemmas 11.1, 11.2, and 11.3. For readability, we defer the proofs of these lemmas to Subsection 11.2.

<sup>21</sup> Note that in the definition of the min-entropy of the combined public key, the long-term public key \(\mathsf{pk}_s\) is fixed, and the min-entropy is taken over honestly generated combined public keys derived from \(\mathsf{pk}_s\).

<!-- PDF page 79 -->

**Lemma 11.1.** With the notation and assumptions of Theorem 9.3, there exist adversaries \(\mathcal{B}_1\), \(\mathcal{C}\), and \(\mathcal{Z}\) running in time comparable to that of \(\mathcal{A}\), such that

\[
\mathsf{Adv}^{\mathsf{FM}_1\text{-}\mathsf{KS}}_{\mathsf{pMAKE}}(\mathcal{A}) \le NS^2\Big(2\,\mathsf{Adv}^{\mathsf{IND}\text{-}\mathsf{SCCA}}_{\mathsf{AFS}\text{-}\mathsf{KEM}}(\mathcal{B}_1) + \mathsf{Adv}^{\mathsf{dual}\text{-}\mathsf{PRF}}_{\mathsf{PRF}}(\mathcal{Z}) + 2(N+1)\,\mathsf{Adv}^{\mathsf{SPK}\text{-}\mathsf{Bind}}_{\mathsf{AFS}\text{-}\mathsf{KEM}}(\mathcal{C}) + 2\delta\Big).
\]

\[
\mathsf{Adv}^{\mathsf{FM}_2\text{-}\mathsf{KS}}_{\mathsf{pMAKE}}(\mathcal{A}) \le NS^2\Big(2\,\mathsf{Adv}^{\mathsf{IND}\text{-}\mathsf{SCCA}}_{\mathsf{AFS}\text{-}\mathsf{KEM}}(\mathcal{B}_1) + \mathsf{Adv}^{\mathsf{dual}\text{-}\mathsf{PRF}}_{\mathsf{PRF}}(\mathcal{Z}) + (3N+2)\,\mathsf{Adv}^{\mathsf{SPK}\text{-}\mathsf{Bind}}_{\mathsf{AFS}\text{-}\mathsf{KEM}}(\mathcal{C}) + 2\delta\Big).
\]

**Lemma 11.2.** With the notations and assumptions of the proof of Theorem 9.3, and with PRF modeled as a random oracle \(\mathsf{G}\) to which the adversary makes at most \(q_{\mathsf{G}}\) queries, there exist adversaries \(\mathcal{B}_2\), \(\mathcal{C}\), \(\mathcal{D}\), and \(\mathcal{F}\), running in time comparable to that of \(\mathcal{A}\), such that

\[
\begin{aligned}
\mathsf{Adv}^{\mathsf{FM}_3\text{-}\mathsf{KS}}_{\mathsf{pMAKE}}(\mathcal{A}) \le{}& 2NS^2\left(2\,\mathsf{Adv}^{\mathsf{IND}\text{-}\mathsf{ECPA}}_{\mathsf{AFS}\text{-}\mathsf{KEM}}(\mathcal{B}_2) + \frac{q_{\mathsf{G}}}{\lvert\mathcal{K}\rvert}\right) + 4NS^2\delta + 4NS^3 \cdot \mathsf{Adv}^{\mathsf{Key}\text{-}\mathsf{Coll}}_{\mathsf{AFS}\text{-}\mathsf{KEM}}(\mathcal{F}) \\
&+ 4N^2S^2 \cdot \mathsf{Adv}^{\mathsf{RSPK}\text{-}\mathsf{Bind}}_{\mathsf{AFS}\text{-}\mathsf{KEM}}(\mathcal{D}) + 4N(N+1)(N+2)S^2 \cdot \mathsf{Adv}^{\mathsf{SPK}\text{-}\mathsf{Bind}}_{\mathsf{AFS}\text{-}\mathsf{KEM}}(\mathcal{C}).
\end{aligned}
\]

\[
\begin{aligned}
\mathsf{Adv}^{\mathsf{FM}_4\text{-}\mathsf{KS}}_{\mathsf{pMAKE}}(\mathcal{A}) \le{}& 2NS^2\left(2\,\mathsf{Adv}^{\mathsf{IND}\text{-}\mathsf{ECPA}}_{\mathsf{AFS}\text{-}\mathsf{KEM}}(\mathcal{B}_2) + \frac{q_{\mathsf{G}}}{\lvert\mathcal{K}\rvert}\right) + 4NS^2\delta + 4NS^3 \cdot \mathsf{Adv}^{\mathsf{Key}\text{-}\mathsf{Coll}}_{\mathsf{AFS}\text{-}\mathsf{KEM}}(\mathcal{F}) \\
&+ 4N^2S^2 \cdot \mathsf{Adv}^{\mathsf{RSPK}\text{-}\mathsf{Bind}}_{\mathsf{AFS}\text{-}\mathsf{KEM}}(\mathcal{D}) + 4N(N+1)(N+2)S^2 \cdot \mathsf{Adv}^{\mathsf{SPK}\text{-}\mathsf{Bind}}_{\mathsf{AFS}\text{-}\mathsf{KEM}}(\mathcal{C}).
\end{aligned}
\]

**Lemma 11.3.** With the notation and assumptions of Theorem 9.3, there exist adversaries \(\mathcal{B}_3\), \(\mathcal{D}\), \(\mathcal{F}\), and \(\mathcal{Z}\), running in time comparable to that of \(\mathcal{A}\), such that

\[
\begin{aligned}
\mathsf{Adv}^{\mathsf{FM}_5\text{-}\mathsf{KS}}_{\mathsf{pMAKE}}(\mathcal{A}) \le{}& NS\Big(2\,\mathsf{Adv}^{\mathsf{IND}\text{-}\mathsf{LCK}\text{-}\mathsf{SCCA}}_{\mathsf{AFS}\text{-}\mathsf{KEM}}(\mathcal{B}_3) + \mathsf{Adv}^{\mathsf{dual}\text{-}\mathsf{PRF}}_{\mathsf{PRF}}(\mathcal{Z}) + 2\,\mathsf{Adv}^{\mathsf{RSPK}\text{-}\mathsf{Bind}}_{\mathsf{AFS}\text{-}\mathsf{KEM}}(\mathcal{D})\Big) \\
&+ 2NS^2\Big(2\,\mathsf{Adv}^{\mathsf{Key}\text{-}\mathsf{Coll}}_{\mathsf{AFS}\text{-}\mathsf{KEM}}(\mathcal{F}) + \delta\Big).
\end{aligned}
\]

\[
\begin{aligned}
\mathsf{Adv}^{\mathsf{FM}_6\text{-}\mathsf{KS}}_{\mathsf{pMAKE}}(\mathcal{A}) \le{}& NS\Big(2\,\mathsf{Adv}^{\mathsf{IND}\text{-}\mathsf{LCK}\text{-}\mathsf{SCCA}}_{\mathsf{AFS}\text{-}\mathsf{KEM}}(\mathcal{B}_3) + \mathsf{Adv}^{\mathsf{dual}\text{-}\mathsf{PRF}}_{\mathsf{PRF}}(\mathcal{Z}) + 2\,\mathsf{Adv}^{\mathsf{RSPK}\text{-}\mathsf{Bind}}_{\mathsf{AFS}\text{-}\mathsf{KEM}}(\mathcal{D})\Big) \\
&+ 2NS^2\Big(2\,\mathsf{Adv}^{\mathsf{Key}\text{-}\mathsf{Coll}}_{\mathsf{AFS}\text{-}\mathsf{KEM}}(\mathcal{F}) + \delta\Big).
\end{aligned}
\]

Combining all the above analyses completes the proof in the ROM.

**Proof in the QROM.** This QROM proof follows the same structure as the ROM proof, except for Lemma 11.2, where the function \(G\) = PRF is modeled as a random oracle and therefore must be lifted to the QROM. For readability, we defer the proof of Lemma 11.4 to Subsection 11.2.

**Lemma 11.4 (QROM counterpart of Lemma 11.2).** With the notation and assumptions of Theorem 9.3, and modeling PRF as a quantum-accessible random oracle \(\mathsf{G}\) to which the adversary makes at most \(q_{\mathsf{G}}\) quantum queries, there exist QPT adversaries \(\mathcal{B}_2\), \(\mathcal{C}\), \(\mathcal{D}\), and \(\mathcal{F}\), running in time comparable to that of \(\mathcal{A}\), such that

\[
\begin{aligned}
\mathsf{Adv}^{\mathsf{FM}_3\text{-}\mathsf{KS}}_{\mathsf{pMAKE}}(\mathcal{A}) \le{}& 4NS^2\delta + 4NS^3 \cdot \mathsf{Adv}^{\mathsf{Key}\text{-}\mathsf{Coll}}_{\mathsf{AFS}\text{-}\mathsf{KEM}}(\mathcal{F}) \\
&+ 2NS^2\left(2\sqrt{(q_{\mathsf{G}}+1)\left(2\,\mathsf{Adv}^{\mathsf{IND}\text{-}\mathsf{ECPA}}_{\mathsf{AFS}\text{-}\mathsf{KEM}}(\mathcal{B}_2) + \frac{4q_{\mathsf{G}}}{\lvert\mathcal{K}\rvert} + \beta\right)} + \beta\right).
\end{aligned}
\]

\[
\begin{aligned}
\mathsf{Adv}^{\mathsf{FM}_4\text{-}\mathsf{KS}}_{\mathsf{pMAKE}}(\mathcal{A}) \le{}& 4NS^2\delta + 4NS^3 \cdot \mathsf{Adv}^{\mathsf{Key}\text{-}\mathsf{Coll}}_{\mathsf{AFS}\text{-}\mathsf{KEM}}(\mathcal{F}) \\
&+ 2NS^2\left(2\sqrt{(q_{\mathsf{G}}+1)\left(2\,\mathsf{Adv}^{\mathsf{IND}\text{-}\mathsf{ECPA}}_{\mathsf{AFS}\text{-}\mathsf{KEM}}(\mathcal{B}_2) + \frac{4q_{\mathsf{G}}}{\lvert\mathcal{K}\rvert} + \beta\right)} + \beta\right).
\end{aligned}
\]

where \(\beta = N \cdot \mathsf{Adv}^{\mathsf{RSPK}\text{-}\mathsf{Bind}}_{\mathsf{AFS}\text{-}\mathsf{KEM}}(\mathcal{D}) + (N+1)(N+2) \cdot \mathsf{Adv}^{\mathsf{SPK}\text{-}\mathsf{Bind}}_{\mathsf{AFS}\text{-}\mathsf{KEM}}(\mathcal{C})\).

Combining all the above analyses completes the proof in the QROM. \(\square\)

<!-- PDF page 80 -->

### 11.2 Full Analysis for Lemmas 11.1, 11.2, 11.3, and 11.4

**Lemma 11.1.** With the notation and assumptions of Theorem 9.3, there exist adversaries \(\mathcal{B}_1\), \(\mathcal{C}\), and \(\mathcal{Z}\) running in time comparable to that of \(\mathcal{A}\), such that

\[
\mathsf{Adv}^{\mathsf{FM}_1\text{-}\mathsf{KS}}_{\mathsf{pMAKE}}(\mathcal{A}) \le NS^2\Big(2\,\mathsf{Adv}^{\mathsf{IND}\text{-}\mathsf{SCCA}}_{\mathsf{AFS}\text{-}\mathsf{KEM}}(\mathcal{B}_1) + \mathsf{Adv}^{\mathsf{dual}\text{-}\mathsf{PRF}}_{\mathsf{PRF}}(\mathcal{Z}) + 2(N+1)\,\mathsf{Adv}^{\mathsf{SPK}\text{-}\mathsf{Bind}}_{\mathsf{AFS}\text{-}\mathsf{KEM}}(\mathcal{C}) + 2\delta\Big).
\]

\[
\mathsf{Adv}^{\mathsf{FM}_2\text{-}\mathsf{KS}}_{\mathsf{pMAKE}}(\mathcal{A}) \le NS^2\Big(2\,\mathsf{Adv}^{\mathsf{IND}\text{-}\mathsf{SCCA}}_{\mathsf{AFS}\text{-}\mathsf{KEM}}(\mathcal{B}_1) + \mathsf{Adv}^{\mathsf{dual}\text{-}\mathsf{PRF}}_{\mathsf{PRF}}(\mathcal{Z}) + (3N+2)\,\mathsf{Adv}^{\mathsf{SPK}\text{-}\mathsf{Bind}}_{\mathsf{AFS}\text{-}\mathsf{KEM}}(\mathcal{C}) + 2\delta\Big).
\]

*Proof.* We begin by providing a formal analysis for case \(\mathsf{FM}_1\) and assume that the tested session satisfies \(\mathsf{FM}_1\) (otherwise, the adversary trivially loses the corresponding game). We then derive the proof for Case \(\mathsf{FM}_2\), which follows the same structure as Case \(\mathsf{FM}_1\) except for \(G_4'\).

**Game \(G_0\).** This game corresponds to the original game for \(\mathsf{Adv}^{\mathsf{FM}_1\text{-}\mathsf{KS}}_{\mathsf{pMAKE}}(\mathcal{A})\), thus,

\[
\mathsf{Adv}^{\mathsf{FM}_1\text{-}\mathsf{KS}}_{\mathsf{pMAKE}}(\mathcal{A}) = \mathsf{Adv}^{G_0}(\mathcal{A}).
\]

**Game \(G_1\) (KEM Correctness).** In this game, we abort if the decapsulation of \(\mathsf{ct}_A\) or \(\mathsf{ct}_B\) in \(\pi^{\mathsf{Test}}\) does not equal the corresponding encapsulated key. Let \(\mathsf{ERR}_A\) and \(\mathsf{ERR}_B\) denote the abort events caused by \(\mathsf{ct}_A\) and \(\mathsf{ct}_B\), respectively. We first bound \(\Pr[\mathsf{ERR}_A]\) using the \(\delta\)-correctness of AFS-KEM. The reduction guesses \(\pi^{\mathsf{Test}}\) and \(\pi^{\mathsf{PartialMatch}}\) uniformly from \(S\) sessions, and guesses \(\pi^{\mathsf{Init}}\).actor uniformly from \(N\) parties. Notably, the guess is correct with probability at least \(1/(NS^2)\). Conditioned on this guess being correct, the reduction can perfectly embed the \(\delta\)-correctness experiment of AFS-KEM into the guessed sessions. Therefore, by the \(\delta\)-correctness of AFS-KEM, we have \(\Pr[\mathsf{ERR}_A] \le NS^2\delta\). By a similar argument, we have \(\Pr[\mathsf{ERR}_B] \le NS^2\delta\). By a union bound, \(\Pr[\mathsf{ERR}_A \lor \mathsf{ERR}_B] \le 2NS^2\delta\). Since games \(G_0\) and \(G_1\) differ only if \(\mathsf{ERR}_A \lor \mathsf{ERR}_B\) occurs, it follows that

\[
\left\lvert \mathsf{Adv}^{G_0}(\mathcal{A}) - \mathsf{Adv}^{G_1}(\mathcal{A}) \right\rvert \le 2NS^2\delta.
\]

**Game \(G_2\) (Peer acceptance implies a matching session).** In this game, we define the \(\mathsf{BAD}\) event as the event that the PartialMatch session \(\pi'\) accepts but is not the matching session of \(\pi\). If the \(\mathsf{BAD}\) event occurs, we abort the game immediately. Note that when the \(\mathsf{BAD}\) event does not occur, Games \(G_1\) and \(G_2\) are identical from the adversary's view. Therefore,

\[
\left\lvert \mathsf{Adv}^{G_1}(\mathcal{A}) - \mathsf{Adv}^{G_2}(\mathcal{A}) \right\rvert \le \Pr[\mathsf{BAD} : G_1].
\]

Next, we analyze \(\Pr[\mathsf{BAD} : G_1]\). Let \(\pi^{\mathsf{Init}}\) (resp. \(\pi^{\mathsf{Resp}}\)) be the initiator (resp. responder) session among \(\pi, \pi'\). If \(\mathsf{BAD}\) occurs in \(G_1\), then both \(\pi^{\mathsf{Init}}\) and \(\pi^{\mathsf{Resp}}\) accept, but the tuple \((\mathsf{id}_A, \mathsf{c}^{A}_{\mathsf{seed}}, \mathsf{id}_B, \mathsf{c}^{B}_{\mathsf{seed}})\) maintained in \(\pi^{\mathsf{Init}}\) is different from the tuple \((\mathsf{id}'_A, \mathsf{c}'^{A}_{\mathsf{seed}}, \mathsf{id}'_B, \mathsf{c}'^{B}_{\mathsf{seed}})\) maintained in \(\pi^{\mathsf{Resp}}\). We consider the following four cases.

- **Case 1:** If \(\mathsf{id}_A \ne \mathsf{id}'_A\), we construct an adversary \(\mathcal{C}\) against the SPK-Bind security of AFS-KEM as follows. Adversary \(\mathcal{C}\) receives the challenge tuple \((\mathsf{cpk}^*, \mathsf{seed}^*_e, \mathsf{pk}^*_s, \mathsf{sk}^*_s, \overline{\mathsf{pk}}^*_s, \overline{\mathsf{sk}}^*_s)\) and perfectly simulates Game \(G_1\) for \(\mathcal{A}\), except that it first guesses the sessions \(\pi^{\mathsf{Init}}\) and \(\pi^{\mathsf{Resp}}\) uniformly over the \(S\) sessions, and guesses the identities \(\mathsf{id}_A\) and \(\mathsf{id}'_A\) uniformly over the \(N\) parties. Notably, \(\mathcal{C}\) guesses correctly with probability at least \(1/(N^2S^2)\). Then \(\mathcal{C}\) sets \(\mathsf{pk}_{\mathsf{id}_A} = \mathsf{pk}^*_s\) and \(\mathsf{pk}_{\mathsf{id}'_A} = \overline{\mathsf{pk}}^*_s\). Moreover, \(\mathcal{C}\) embeds \(\mathsf{seed}_A = \mathsf{seed}^*_e\) and \(\mathsf{cpk}_A = \mathsf{cpk}^*\) into the session \(\pi^{\mathsf{Init}}\). When \(\pi^{\mathsf{Resp}}\) receives \((\mathsf{id}'_A, \mathsf{ct}_B, \mathsf{c}'^{A}_{\mathsf{seed}})\), \(\mathcal{C}\) honestly decrypts \(\mathsf{c}'^{A}_{\mathsf{seed}}\) and outputs the corresponding \(\mathsf{seed}'_A\) to its challenger. Let \((\mathsf{pk}^{A'}_e, \mathsf{sk}^{A'}_e) \leftarrow \mathsf{EKeyGen}_c(\mathsf{cpk}^*, \mathsf{seed}'_A)\) and \(\mathsf{pk}'_A \leftarrow \mathsf{ExtractPK}(\mathsf{cpk}^*, \mathsf{pk}^{A'}_e)\). Since \(\mathsf{CA}_{\mathsf{Verf}}(\mathsf{id}'_A, \mathsf{pk}'_A) = 1\) and \(\mathsf{pk}_{\mathsf{id}'_A} = \overline{\mathsf{pk}}^*_s\), we have \(\mathsf{pk}'_A = \overline{\mathsf{pk}}^*_s\). Therefore, if the \(\mathsf{BAD}\) event occurs in this case and \(\mathcal{C}\) guesses correctly, then \(\mathcal{C}\) wins its static public-key binding game. Hence, \(\Pr[\mathsf{BAD} : \text{Case 1}] \le N^2S^2 \cdot \mathsf{Adv}^{\mathsf{SPK}\text{-}\mathsf{Bind}}_{\mathsf{AFS}\text{-}\mathsf{KEM}}(\mathcal{C})\).
- **Case 2:** If \(\mathsf{id}_B \ne \mathsf{id}'_B\), the analysis is similar to Case 1. We also construct an adversary \(\mathcal{C}\)<sup>22</sup> against the SPK-Bind security of AFS-KEM as follows. Adversary \(\mathcal{C}\) receives the challenge tuple

<sup>22</sup> We reuse the notation \(\mathcal{C}\) for simplicity in these four cases.

<!-- PDF page 81 -->

\((\mathsf{cpk}^*, \mathsf{seed}^*_e, \mathsf{pk}^*_s, \mathsf{sk}^*_s, \overline{\mathsf{pk}}^*_s, \overline{\mathsf{sk}}^*_s)\) and perfectly simulates Game \(G_1\) for \(\mathcal{A}\), except that it first randomly guesses \(\pi^{\mathsf{Init}}\), \(\pi^{\mathsf{Resp}}\), \(\mathsf{id}_B\), and \(\mathsf{id}'_B\), with success probability at least \(1/(N^2S^2)\). Then \(\mathcal{C}\) sets \(\mathsf{pk}_{\mathsf{id}'_B} = \mathsf{pk}^*_s\) and \(\mathsf{pk}_{\mathsf{id}_B} = \overline{\mathsf{pk}}^*_s\). Moreover, \(\mathcal{C}\) embeds \(\mathsf{seed}_B = \mathsf{seed}^*_e\) and \(\mathsf{cpk}_B = \mathsf{cpk}^*\) into the session \(\pi^{\mathsf{Resp}}\). When \(\pi^{\mathsf{Init}}\) receives \((\mathsf{id}'_B, \mathsf{c}'^{B}_{\mathsf{seed}})\), \(\mathcal{C}\) honestly decrypts \(\mathsf{c}'^{B}_{\mathsf{seed}}\) and outputs the corresponding \(\mathsf{seed}'_B\) to its challenger. Let \((\mathsf{pk}^{B'}_e, \mathsf{sk}^{B'}_e) \leftarrow \mathsf{EKeyGen}_c(\mathsf{cpk}^*, \mathsf{seed}'_B)\) and \(\mathsf{pk}'_B \leftarrow \mathsf{ExtractPK}(\mathsf{cpk}^*, \mathsf{pk}^{B'}_e)\). Since \(\mathsf{CA}_{\mathsf{Verf}}(\mathsf{id}_B, \mathsf{pk}'_B) = 1\) and \(\mathsf{pk}_{\mathsf{id}_B} = \overline{\mathsf{pk}}^*_s\), we have \(\mathsf{pk}'_B = \overline{\mathsf{pk}}^*_s\). Therefore, if the \(\mathsf{BAD}\) event occurs in this case and \(\mathcal{C}\) guesses correctly, then \(\mathcal{C}\) also wins its static public-key binding game. Hence, \(\Pr[\mathsf{BAD} : \text{Case 2}] \le N^2S^2 \cdot \mathsf{Adv}^{\mathsf{SPK}\text{-}\mathsf{Bind}}_{\mathsf{AFS}\text{-}\mathsf{KEM}}(\mathcal{C})\).
- **Case 3:** If \(\mathsf{id}_A = \mathsf{id}'_A\) and \(\mathsf{c}^{A}_{\mathsf{seed}} \ne \mathsf{c}'^{A}_{\mathsf{seed}}\), we also construct an adversary \(\mathcal{C}\) against the SPK-Bind security of AFS-KEM as follows. Adversary \(\mathcal{C}\) receives the challenge tuple \((\mathsf{cpk}^*, \mathsf{seed}^*_e, \mathsf{pk}^*_s, \mathsf{sk}^*_s, \overline{\mathsf{pk}}^*_s, \overline{\mathsf{sk}}^*_s)\) and perfectly simulates Game \(G_1\) for \(\mathcal{A}\), except that it first randomly guesses \(\pi^{\mathsf{Init}}\), \(\pi^{\mathsf{Resp}}\), and \(\mathsf{id}_A\), with success probability at least \(1/(NS^2)\). \(\mathcal{C}\) then sets \(\mathsf{pk}_{\mathsf{id}_A} = \mathsf{pk}^*_s\) and embeds \(\mathsf{seed}_A = \mathsf{seed}^*_e\) and \(\mathsf{cpk}_A = \mathsf{cpk}^*\) into \(\pi^{\mathsf{Init}}\). When \(\pi^{\mathsf{Resp}}\) receives a pair \((\mathsf{id}_A, \mathsf{ct}_B, \mathsf{c}'^{A}_{\mathsf{seed}})\), \(\mathcal{C}\) honestly decrypts \(\mathsf{c}'^{A}_{\mathsf{seed}}\) and outputs the corresponding \(\mathsf{seed}'_A\) to its challenger. Let \((\mathsf{pk}^{A'}_e, \mathsf{sk}^{A'}_e) \leftarrow \mathsf{EKeyGen}_c(\mathsf{cpk}^*, \mathsf{seed}'_A)\) and \(\mathsf{pk}'_A \leftarrow \mathsf{ExtractPK}(\mathsf{cpk}^*, \mathsf{pk}^{A'}_e)\). Since \(\mathsf{CA}_{\mathsf{Verf}}(\mathsf{id}_A, \mathsf{pk}'_A) = 1\) and \(\mathsf{pk}_{\mathsf{id}_A} = \mathsf{pk}^*_s\), we have \(\mathsf{pk}'_s = \mathsf{pk}^*_s\). Moreover, since \(\mathsf{c}^{A}_{\mathsf{seed}} \ne \mathsf{c}'^{A}_{\mathsf{seed}}\) and the OTP key used to recover the seed is the same, we have \(\mathsf{seed}'_A \ne \mathsf{seed}^*_e\). Therefore, if the \(\mathsf{BAD}\) event occurs in this case and \(\mathcal{C}\) guesses correctly, then \(\mathcal{C}\) wins the static public-key binding game. Hence, \(\Pr[\mathsf{BAD} : \text{Case 3}] \le NS^2 \mathsf{Adv}^{\mathsf{SPK}\text{-}\mathsf{Bind}}_{\mathsf{AFS}\text{-}\mathsf{KEM}}(\mathcal{C})\).
- **Case 4:** If \(\mathsf{id}_B = \mathsf{id}'_B\) and \(\mathsf{c}^{B}_{\mathsf{seed}} \ne \mathsf{c}'^{B}_{\mathsf{seed}}\), the analysis is analogous to Case 3. We construct an adversary \(\mathcal{C}\) against the SPK-Bind security of AFS-KEM. Adversary \(\mathcal{C}\) receives the challenge tuple \((\mathsf{cpk}^*, \mathsf{seed}^*_e, \mathsf{pk}^*_s, \mathsf{sk}^*_s, \overline{\mathsf{pk}}^*_s, \overline{\mathsf{sk}}^*_s)\) and perfectly simulates Game \(G_1\) for \(\mathcal{A}\), except that it first randomly guesses \(\pi^{\mathsf{Init}}\), \(\pi^{\mathsf{Resp}}\), and \(\mathsf{id}_B\), with success probability at least \(1/(NS^2)\). \(\mathcal{C}\) sets \(\mathsf{pk}_{\mathsf{id}_B} = \mathsf{pk}^*_s\) and embeds \(\mathsf{seed}_B = \mathsf{seed}^*_e\) and \(\mathsf{cpk}_B = \mathsf{cpk}^*\) into \(\pi^{\mathsf{Resp}}\). When \(\pi^{\mathsf{Init}}\) receives \((\mathsf{id}_B, \mathsf{c}'^{B}_{\mathsf{seed}})\), \(\mathcal{C}\) honestly decrypts \(\mathsf{c}'^{B}_{\mathsf{seed}}\) and outputs the corresponding \(\mathsf{seed}'_B\) to its challenger. Let \((\mathsf{pk}^{B'}_e, \mathsf{sk}^{B'}_e) \leftarrow \mathsf{EKeyGen}_c(\mathsf{cpk}^*, \mathsf{seed}'_B)\) and \(\mathsf{pk}'_B \leftarrow \mathsf{ExtractPK}(\mathsf{cpk}^*, \mathsf{pk}^{B'}_e)\). Since \(\mathsf{CA}_{\mathsf{Verf}}(\mathsf{id}_B, \mathsf{pk}'_B) = 1\) and \(\mathsf{pk}_{\mathsf{id}_B} = \mathsf{pk}^*_s\), we have \(\mathsf{pk}'_B = \mathsf{pk}^*_s\). Moreover, we have \(\mathsf{seed}'_B \ne \mathsf{seed}^*_e\) since \(\mathsf{c}^{B}_{\mathsf{seed}} \ne \mathsf{c}'^{B}_{\mathsf{seed}}\). Therefore, if the \(\mathsf{BAD}\) event occurs in this case and \(\mathcal{C}\) guesses correctly, then \(\mathcal{C}\) wins the static public-key binding game. Hence, \(\Pr[\mathsf{BAD} : \text{Case 4}] \le NS^2 \mathsf{Adv}^{\mathsf{SPK}\text{-}\mathsf{Bind}}_{\mathsf{AFS}\text{-}\mathsf{KEM}}(\mathcal{C})\).

Combining the above cases, we have

\[
\left\lvert \mathsf{Adv}^{G_1}(\mathcal{A}) - \mathsf{Adv}^{G_2}(\mathcal{A}) \right\rvert \le 2(N+1)NS^2 \cdot \mathsf{Adv}^{\mathsf{SPK}\text{-}\mathsf{Bind}}_{\mathsf{AFS}\text{-}\mathsf{KEM}}(\mathcal{C}).
\]

**Game \(G_3\) (Guessing \(\pi^{\mathsf{Test}}\).actor, \(\pi^{\mathsf{Test}}\), and \(\pi^{\mathsf{PartialMatch}}\)).** In game \(G_3\), we first guess the actor identity of the test session, and further guess the test session \(\pi^{\mathsf{Test}}\) and its corresponding (unique) PartialMatch session \(\pi^{\mathsf{PartialMatch}}\). If any of the guesses is incorrect, the game is aborted. Concretely, we sample \(P^*\) uniformly from the \(N\) parties, and sample two session instances \(\pi, \pi'\) uniformly from the at most \(S\) sessions, respectively. If any of the guesses is incorrect (i.e., \(P^* \ne \pi^{\mathsf{Test}}\).actor, or \(\pi \ne \pi^{\mathsf{Test}}\), or \(\pi' \ne \pi^{\mathsf{PartialMatch}}\)), the game is aborted. The probability of guessing correctly is \(1/(NS^2)\), and therefore

\[
\mathsf{Adv}^{G_0}(\mathcal{A}) \le NS^2 \mathsf{Adv}^{G_3}(\mathcal{A}).
\]

**Game \(G_4\) (Random \(\mathsf{K}_A\) or \(\mathsf{K}_B\)).** In this game, if \(\pi\).role = Init (resp. \(\pi\).role = Resp), we replace the KEM key \(\mathsf{K}_A\) (resp. \(\mathsf{K}_B\)) in the tested session \(\pi\) and its (unique) PartialMatch session \(\pi'\) with an independently uniform key \(\tilde{k} \xleftarrow{\$} \mathcal{K}\).

For any adversary \(\mathcal{A}\) that can distinguish \(G_3\) from \(G_4\), we construct an adversary \(\mathcal{B}_1\) against the IND-SCCA security of AFS-KEM. Adversary \(\mathcal{B}_1\) interacts with its AFS-KEM challenger and receives a tuple \((\mathsf{cpk}^*, \mathsf{pk}^*_s, \mathsf{seed}^*_e, \mathsf{ct}^*, \mathsf{K}^*_b)\), where \(\mathsf{K}^*_b\) equals the real encapsulated key if \(b = 0\) and a uniform random key if \(b = 1\). It then simulates the view of \(\mathcal{A}\) as in \(G_4\), except that

- \(\mathcal{B}_1\) sets \(\mathsf{pk}^*_s\) as the long-term public key of \(P^*\). It embeds \((\mathsf{cpk}_A, \mathsf{ct}_A) = (\mathsf{cpk}^*, \mathsf{ct}^*)\) (resp. \((\mathsf{cpk}_B, \mathsf{ct}_B) = (\mathsf{cpk}^*, \mathsf{ct}^*)\)) into the tested session \(\pi\) and its PartialMatch session \(\pi'\) when \(\pi\).role = Init (resp. \(\pi\).role = Resp), and uses \(\mathsf{K}^*_b\) as the KEM key \(\mathsf{K}_A\) (resp. \(\mathsf{K}_B\)) in both sessions \(\pi\) and \(\pi'\). Using \(\mathsf{seed}^*_e\) and \(\mathsf{K}^*_b\), \(\mathcal{B}_1\) can honestly simulate both sessions.

<!-- PDF page 82 -->

- For each non-tested session \(\hat{\pi} \ne \pi\) of \(P^*\), \(\mathcal{B}_1\) independently queries \(\mathcal{O}^{\mathsf{EKeyGen}}()\) to obtain a fresh tuple \((\mathsf{cpk}, \mathsf{pk}_e, \mathsf{sk}_e, \mathsf{seed})\) for the session, and sets the \(\mathsf{cpk}_A\) message of \(\hat{\pi}\) to be \(\mathsf{cpk}\) (resp. sets the \(\mathsf{cpk}_B\) message to be \(\mathsf{cpk}\)) when \(\hat{\pi}\).role = Init (resp. \(\hat{\pi}\).role = Resp). Upon receiving the corresponding KEM ciphertext \(\mathsf{ct}\) for \(\hat{\pi}\), \(\mathcal{B}_1\) queries \(\mathcal{O}^{\mathsf{Dec}_s}(\mathsf{cpk}, \mathsf{ct})\) to obtain the KEM key \(\mathsf{K}_A\) (resp. \(\mathsf{K}_B\)) when \(\hat{\pi}\).role = Init (resp. \(\hat{\pi}\).role = Resp), and continues the simulation of that session honestly.

When \(b = 0\), \(\mathcal{B}_1\) perfectly simulates \(G_3\), and when \(b = 1\), \(\mathcal{B}_1\) perfectly simulates \(G_4\). That is, \(\Pr[\mathcal{B}_1 \Rightarrow 1 : b = 0] = \Pr[G_3^{\mathcal{A}} \Rightarrow 1]\) and \(\Pr[\mathcal{B}_1 \Rightarrow 1 : b = 1] = \Pr[G_4^{\mathcal{A}} \Rightarrow 1]\). Therefore, we have

\[
\left\lvert \mathsf{Adv}^{G_3}(\mathcal{A}) - \mathsf{Adv}^{G_4}(\mathcal{A}) \right\rvert \le 2\,\mathsf{Adv}^{\mathsf{IND}\text{-}\mathsf{SCCA}}_{\mathsf{AFS}\text{-}\mathsf{KEM}}(\mathcal{B}_1).
\]

**Game \(G_5\) (Random \(\mathsf{K}_{\mathsf{SESSION}}\), \(\mathsf{K}^{A}_{\mathsf{ENC}}\), \(\mathsf{K}^{B}_{\mathsf{ENC}}\)).** In this game, we replace the keys \(\mathsf{K}_{\mathsf{SESSION}}\), \(\mathsf{K}^{A}_{\mathsf{ENC}}\), \(\mathsf{K}^{B}_{\mathsf{ENC}}\) in the sessions \(\pi\) and \(\pi'\) with independently sampled uniform keys \(\hat{\mathsf{K}}_{\mathsf{SESSION}}\), \(\hat{\mathsf{K}}^{A}_{\mathsf{ENC}}\), \(\hat{\mathsf{K}}^{B}_{\mathsf{ENC}}\), respectively.

For any adversary \(\mathcal{A}\) that can distinguish \(G_4\) from \(G_5\), we construct an adversary \(\mathcal{Z}\) against the dual-PRF security of the underlying PRF. Adversary \(\mathcal{Z}\) is given oracle access to \(O_b(\cdot)\), where \(O_0\) implements the real PRF and \(O_1\) implements a uniformly random function. Adversary \(\mathcal{Z}\) simulates the view of \(\mathcal{A}\) exactly as in Game \(G_4\), except that it computes \((\mathsf{K}_{\mathsf{SESSION}}, \mathsf{K}^{A}_{\mathsf{ENC}}, \mathsf{K}^{B}_{\mathsf{ENC}})\) for the sessions \(\pi\) and \(\pi'\) by querying its oracle \(O_b(\cdot)\). Notably, if \(\pi\).role = Init, \(\mathcal{Z}\) queries the corresponding \(O_b(\mathsf{K}_B)\); otherwise, it queries the corresponding \(O_b(\mathsf{K}_A)\) in \(\pi\) and \(\pi'\). When \(b = 0\), the oracle \(O_0\) corresponds to the real PRF, and the simulation is identical to Game \(G_4\). When \(b = 1\), the oracle \(O_1\) is a truly random function, and the simulation is identical to Game \(G_5\). Thus, \(\Pr[\mathcal{Z} \Rightarrow 1 \mid b = 0] = \Pr[G_4^{\mathcal{A}} \Rightarrow 1]\) and \(\Pr[\mathcal{Z} \Rightarrow 1 \mid b = 1] = \Pr[G_5^{\mathcal{A}} \Rightarrow 1]\). Therefore, we obtain

\[
\left\lvert \mathsf{Adv}^{G_4}(\mathcal{A}) - \mathsf{Adv}^{G_5}(\mathcal{A}) \right\rvert \le \mathsf{Adv}^{\mathsf{dual}\text{-}\mathsf{PRF}}_{\mathsf{PRF}}(\mathcal{Z}).
\]

**Analysis of \(G_5\).** In \(G_5\), the session key \(\mathsf{K}_{\mathsf{SESSION}}\) of the tested session \(\pi\) is uniformly random for \(\mathcal{A}\), and there may be one accepted session (which must be the matching session) that uses the same session key \(\mathsf{K}_{\mathsf{SESSION}}\), and we do not allow the adversary to reveal this session key for the matching session of \(\pi\). Note that all session keys in other accepted sessions are independent of \(\mathsf{K}_{\mathsf{SESSION}}\). Therefore, we have

\[
\mathsf{Adv}^{G_5}(\mathcal{A}) = 0.
\]

Combining all the bounds derived above completes the proof for case \(\mathsf{FM}_1\). \(\square\)

**Proof of Case \(\mathsf{FM}_2\).** This proof follows the same structure as that for case \(\mathsf{FM}_1\), except for \(G_4'\). We only highlight the differences below. Notably, we assume that the tested session satisfies \(\mathsf{FM}_2\).

**Game \(G_0'\).** This game corresponds to the original game defining \(\mathsf{Adv}^{\mathsf{FM}_2\text{-}\mathsf{KS}}_{\mathsf{pMAKE}}(\mathcal{A})\). Thus,

\[
\mathsf{Adv}^{\mathsf{FM}_2\text{-}\mathsf{KS}}_{\mathsf{pMAKE}}(\mathcal{A}) = \mathsf{Adv}^{G_0'}(\mathcal{A}).
\]

**Game \(G_1'\) (KEM-Correctness).** In this game, we abort if the decapsulation of \(\mathsf{ct}_A\) or \(\mathsf{ct}_B\) in \(\pi^{\mathsf{Test}}\) does not equal the corresponding encapsulated key. Similar to the analysis of Game \(G_1\) in case \(\mathsf{FM}_1\), we have

\[
\left\lvert \mathsf{Adv}^{G_0'}(\mathcal{A}) - \mathsf{Adv}^{G_1'}(\mathcal{A}) \right\rvert \le 2NS^2\delta.
\]

**Game \(G_2'\) (Peer acceptance implies a matching session).** In this game, we define the \(\mathsf{BAD}\) event as the event that the PartialMatch session \(\pi'\) accepts but is not the matching session of \(\pi\). If the \(\mathsf{BAD}\) event occurs, we abort the game immediately. The analysis is identical to that of Game \(G_2\) in case \(\mathsf{FM}_1\), yielding

\[
\left\lvert \mathsf{Adv}^{G_1'}(\mathcal{A}) - \mathsf{Adv}^{G_2'}(\mathcal{A}) \right\rvert \le 2(N+1)NS^2 \cdot \mathsf{Adv}^{\mathsf{SPK}\text{-}\mathsf{Bind}}_{\mathsf{AFS}\text{-}\mathsf{KEM}}(\mathcal{C}).
\]

**Game \(G_3'\) (Guessing \(\pi^{\mathsf{Test}}\).peer, \(\pi^{\mathsf{Test}}\), and \(\pi^{\mathsf{PartialMatch}}\)).** In game \(G_3'\), we first guess the peer identity of the test session, and further guess the test session \(\pi^{\mathsf{Test}}\) and its corresponding (unique) PartialMatch session \(\pi^{\mathsf{PartialMatch}}\). If any of the guesses is incorrect, the game is aborted. Concretely, we sample \(P^*\) uniformly from the \(N\) parties, and sample two session instances \(\pi, \pi'\) uniformly from the at

<!-- PDF page 83 -->

most \(S\) sessions, respectively. If any of the guesses is incorrect, i.e., \(P^* \ne \pi^{\mathsf{Test}}\).peer, \(\pi \ne \pi^{\mathsf{Test}}\), or \(\pi' \ne \pi^{\mathsf{PartialMatch}}\), the game is aborted. The probability of guessing correctly is \(1/(NS^2)\). Therefore,

\[
\mathsf{Adv}^{G_2'}(\mathcal{A}) \le NS^2 \mathsf{Adv}^{G_3'}(\mathcal{A}).
\]

**Game \(G_4'\).** In this game, we define the \(\mathsf{flag}\) event as \(\pi^{\mathsf{PartialMatch}}\).actor \(\ne P^*\). If the \(\mathsf{flag}\) event occurs, the game aborts immediately. In particular, after this game hop, we must have \(\pi^{\mathsf{PartialMatch}}\).actor = \(P^*\), where \(P^*\) is not corrupted by the adversary. Since \(G_3'\) and \(G_4'\) are identical unless the \(\mathsf{flag}\) event occurs, we have

\[
\left\lvert \mathsf{Adv}^{G_3'}(\mathcal{A}) - \mathsf{Adv}^{G_4'}(\mathcal{A}) \right\rvert \le \Pr[\mathsf{flag}].
\]

If the \(\mathsf{flag}\) event occurs, we construct an adversary \(\mathcal{C}\) against the static public key binding security of AFS-KEM as follows. Adversary \(\mathcal{C}\) receives a challenge tuple \((\mathsf{cpk}^*, \mathsf{seed}^*_e, \mathsf{pk}^*_s, \mathsf{sk}^*_s, \overline{\mathsf{pk}}^*_s, \overline{\mathsf{sk}}^*_s)\) and perfectly simulates Game \(G_3'\) for \(\mathcal{A}\), except that it samples \(B^*\) uniformly from \(N\) parties and aborts if \(B^* \ne \pi^{\mathsf{PartialMatch}}\).actor. Notably, \(\mathcal{C}\) guesses correctly with probability \(1/N\).

Then \(\mathcal{C}\) sets \(\mathsf{pk}_{B^*} = \mathsf{pk}^*_s\) and \(\mathsf{pk}_{P^*} = \overline{\mathsf{pk}}^*_s\). Moreover, \(\mathcal{C}\) embeds \(\mathsf{seed}_A = \mathsf{seed}^*_e\) and \(\mathsf{cpk}_A = \mathsf{cpk}^*\) (resp. \(\mathsf{seed}_B = \mathsf{seed}^*_e\) and \(\mathsf{cpk}_B = \mathsf{cpk}^*\)) into \(\pi^{\mathsf{PartialMatch}}\) if \(\pi\).role = Resp (resp. \(\pi\).role = Init). When \(\pi\) receives an OTP ciphertext \(\mathsf{c}\), \(\mathcal{C}\) honestly decrypts \(\mathsf{c}\) and outputs the corresponding \(\mathsf{seed}'_e\) to its challenger. Let \((\mathsf{pk}'_e, \mathsf{sk}'_e) \leftarrow \mathsf{EKeyGen}_c(\mathsf{cpk}^*, \mathsf{seed}'_e)\) and \(\mathsf{pk}'_s \leftarrow \mathsf{ExtractPK}(\mathsf{cpk}^*, \mathsf{pk}'_e)\). Since \(\mathsf{CA}_{\mathsf{Verf}}(\mathsf{id}_{P^*}, \mathsf{pk}'_s) = 1\) and \(\mathsf{pk}_{P^*} = \overline{\mathsf{pk}}^*_s\), we conclude that \(\mathsf{pk}'_s = \overline{\mathsf{pk}}^*_s\). Therefore, if the \(\mathsf{flag}\) event occurs and \(\mathcal{C}\) guesses correctly, adversary \(\mathcal{C}\) wins its static public key binding game. Hence,

\[
\left\lvert \mathsf{Adv}^{G_3'}(\mathcal{A}) - \mathsf{Adv}^{G_4'}(\mathcal{A}) \right\rvert \le N \cdot \mathsf{Adv}^{\mathsf{SPK}\text{-}\mathsf{Bind}}_{\mathsf{AFS}\text{-}\mathsf{KEM}}(\mathcal{C}).
\]

**Game \(G_5'\) (Random \(\mathsf{K}_A\) or \(\mathsf{K}_B\)).** In this game, if \(\pi\).role = Resp (resp. \(\pi\).role = Init), we replace the KEM key \(\mathsf{K}_A\) (resp. \(\mathsf{K}_B\)) in the tested session \(\pi\) and its (unique) PartialMatch session \(\pi'\) with an independently uniform key \(\tilde{k} \xleftarrow{\$} \mathcal{K}\). Similarly to the analysis of Game \(G_4\) for case \(\mathsf{FM}_1\), it suffices to interchange the conditions \(\pi\).role = Init and \(\pi\).role = Resp in \(G_4\) to obtain the analysis here. Hence, we can construct an adversary \(\mathcal{B}_1\) against the IND-SCCA security of AFS-KEM such that

\[
\left\lvert \mathsf{Adv}^{G_4'}(\mathcal{A}) - \mathsf{Adv}^{G_5'}(\mathcal{A}) \right\rvert \le 2\,\mathsf{Adv}^{\mathsf{IND}\text{-}\mathsf{SCCA}}_{\mathsf{AFS}\text{-}\mathsf{KEM}}(\mathcal{B}_1).
\]

**Game \(G_6'\) (Random \(\mathsf{K}_{\mathsf{SESSION}}\), \(\mathsf{K}^{A}_{\mathsf{ENC}}\), \(\mathsf{K}^{B}_{\mathsf{ENC}}\)).** In this game, we replace the keys \(\mathsf{K}_{\mathsf{SESSION}}\), \(\mathsf{K}^{A}_{\mathsf{ENC}}\), \(\mathsf{K}^{B}_{\mathsf{ENC}}\) in the sessions \(\pi\) and \(\pi'\) with independently sampled uniform keys \(\hat{\mathsf{K}}_{\mathsf{SESSION}}\), \(\hat{\mathsf{K}}^{A}_{\mathsf{ENC}}\), \(\hat{\mathsf{K}}^{B}_{\mathsf{ENC}}\), respectively. Similar to the analysis of Game \(G_5\) in case \(\mathsf{FM}_1\), we obtain

\[
\left\lvert \mathsf{Adv}^{G_5'}(\mathcal{A}) - \mathsf{Adv}^{G_6'}(\mathcal{A}) \right\rvert \le \mathsf{Adv}^{\mathsf{dual}\text{-}\mathsf{PRF}}_{\mathsf{PRF}}(\mathcal{Z}).
\]

**Analysis of \(G_6'\).** In Game \(G_6'\), the session key \(\mathsf{K}_{\mathsf{SESSION}}\) of the tested session \(\pi\) is uniformly random from the adversary's view. Therefore,

\[
\mathsf{Adv}^{G_6'}(\mathcal{A}) = 0.
\]

Combining all the bounds above completes the proof for case \(\mathsf{FM}_2\). \(\square\)

**Lemma 11.3.** With the notation and assumptions of Theorem 9.3, there exist adversaries \(\mathcal{B}_3\), \(\mathcal{D}\), \(\mathcal{F}\), and \(\mathcal{Z}\), running in time comparable to that of \(\mathcal{A}\), such that

\[
\begin{aligned}
\mathsf{Adv}^{\mathsf{FM}_5\text{-}\mathsf{KS}}_{\mathsf{pMAKE}}(\mathcal{A}) \le{}& NS\Big(2\,\mathsf{Adv}^{\mathsf{IND}\text{-}\mathsf{LCK}\text{-}\mathsf{SCCA}}_{\mathsf{AFS}\text{-}\mathsf{KEM}}(\mathcal{B}_3) + \mathsf{Adv}^{\mathsf{dual}\text{-}\mathsf{PRF}}_{\mathsf{PRF}}(\mathcal{Z}) + 2\,\mathsf{Adv}^{\mathsf{RSPK}\text{-}\mathsf{Bind}}_{\mathsf{AFS}\text{-}\mathsf{KEM}}(\mathcal{D})\Big) \\
&+ 2NS^2\Big(2\,\mathsf{Adv}^{\mathsf{Key}\text{-}\mathsf{Coll}}_{\mathsf{AFS}\text{-}\mathsf{KEM}}(\mathcal{F}) + \delta\Big).
\end{aligned}
\]

\[
\begin{aligned}
\mathsf{Adv}^{\mathsf{FM}_6\text{-}\mathsf{KS}}_{\mathsf{pMAKE}}(\mathcal{A}) \le{}& NS\Big(2\,\mathsf{Adv}^{\mathsf{IND}\text{-}\mathsf{LCK}\text{-}\mathsf{SCCA}}_{\mathsf{AFS}\text{-}\mathsf{KEM}}(\mathcal{B}_3) + \mathsf{Adv}^{\mathsf{dual}\text{-}\mathsf{PRF}}_{\mathsf{PRF}}(\mathcal{Z}) + 2\,\mathsf{Adv}^{\mathsf{RSPK}\text{-}\mathsf{Bind}}_{\mathsf{AFS}\text{-}\mathsf{KEM}}(\mathcal{D})\Big) \\
&+ 2NS^2\Big(2\,\mathsf{Adv}^{\mathsf{Key}\text{-}\mathsf{Coll}}_{\mathsf{AFS}\text{-}\mathsf{KEM}}(\mathcal{F}) + \delta\Big).
\end{aligned}
\]

<!-- PDF page 84 -->

*Proof.* In this lemma, we provide a unified analysis by considering \(\mathsf{Adv}^{(\mathsf{FM}_5\vee\mathsf{FM}_6)\text{-}\mathsf{KS}}_{\mathsf{pMAKE}}(\mathcal{A})\) and showing that the event \(\mathsf{FM}_5\vee\mathsf{FM}_6\) occurs only with negligible probability. In particular, it holds that \(\mathsf{Adv}^{\mathsf{FM}_5\text{-}\mathsf{KS}}_{\mathsf{pMAKE}}(\mathcal{A}) \le \mathsf{Adv}^{(\mathsf{FM}_5\vee\mathsf{FM}_6)\text{-}\mathsf{KS}}_{\mathsf{pMAKE}}(\mathcal{A})\) and \(\mathsf{Adv}^{\mathsf{FM}_6\text{-}\mathsf{KS}}_{\mathsf{pMAKE}}(\mathcal{A}) \le \mathsf{Adv}^{(\mathsf{FM}_5\vee\mathsf{FM}_6)\text{-}\mathsf{KS}}_{\mathsf{pMAKE}}(\mathcal{A})\). The proof of explicit authentication for pMAKE (Theorem 11.5) largely follows the analysis of the cases \(\mathsf{FM}_5 \vee \mathsf{FM}_6\), except for Game \(G_6\). In Game \(G_6\) here, we show that a PartialMatch session of the tested session must exist, whereas in the proof of Theorem 11.5, we show that a matching session must exist.

**Game \(G_0\).** This game corresponds to the original game for \(\mathsf{Adv}^{\mathsf{FM}_5\vee\mathsf{FM}_6\text{-}\mathsf{KS}}_{\mathsf{pMAKE}}(\mathcal{A})\) and we assume that the freshness condition \(\mathsf{FM}_5 \vee \mathsf{FM}_6\) holds for the tested session. Let \(\pi\) denote the tested session in the game. Let \(\pi'\) denote the (unique, if it exists) session such that \((\pi'.\mathsf{cpk}_A, \pi'.\mathsf{ct}_A) = (\pi.\mathsf{cpk}_A, \pi.\mathsf{ct}_A)\) (resp. \((\pi'.\mathsf{cpk}_B, \pi'.\mathsf{ct}_B) = (\pi.\mathsf{cpk}_B, \pi.\mathsf{ct}_B)\)) if \(\pi\).role = Resp (resp. if \(\pi\).role = Init). Notably, we have

\[
\mathsf{Adv}^{\mathsf{FM}_5\vee\mathsf{FM}_6\text{-}\mathsf{KS}}_{\mathsf{pMAKE}}(\mathcal{A}) = \mathsf{Adv}^{G_0}(\mathcal{A}).
\]

**Game \(G_1\) (Abort if Collision in \(\mathsf{K}_A\) or \(\mathsf{K}_B\)).** In this game, we define the \(\mathsf{COLL}\) event as follows: \(\pi'\) exists and \((\pi'.\mathsf{cpk}_B, \pi'.\mathsf{ct}_B) \ne (\pi.\mathsf{cpk}_B, \pi.\mathsf{ct}_B)\) (resp. \((\pi'.\mathsf{cpk}_A, \pi'.\mathsf{ct}_A) \ne (\pi.\mathsf{cpk}_A, \pi.\mathsf{ct}_A)\)) but \(\pi.\mathsf{K}_B = \pi'.\mathsf{K}_B\) (resp. \(\pi.\mathsf{K}_A = \pi'.\mathsf{K}_A\)) when \(\pi\).role = Resp (resp. \(\pi\).role = Init), then the \(\mathsf{COLL}\) event occurs. If the \(\mathsf{COLL}\) event occurs, we abort the game. Since Games \(G_0\) and \(G_1\) are identical unless the \(\mathsf{COLL}\) event occurs, we have

\[
\left\lvert \mathsf{Adv}^{G_0}(\mathcal{A}) - \mathsf{Adv}^{G_1}(\mathcal{A}) \right\rvert \le \Pr[\mathsf{COLL} : G_0].
\]

For simplicity, we consider the case \(\pi\).role = Resp. If the \(\mathsf{COLL}\) event occurs in this case, then \((\pi'.\mathsf{cpk}_B, \pi'.\mathsf{ct}_B) \ne (\pi.\mathsf{cpk}_B, \pi.\mathsf{ct}_B)\) while \(\pi.\mathsf{K}_B = \pi'.\mathsf{K}_B\). We consider the following two subcases.

- **Case 1:** \(\pi'.\mathsf{cpk}_B \ne \pi.\mathsf{cpk}_B\). We construct an adversary \(\mathcal{F}\) against the \(\mathsf{Key}\text{-}\mathsf{Coll}\) game for AFS-KEM as follows. Adversary \(\mathcal{F}\) first chooses \(g = 1\) and receives a tuple \((\mathsf{cpk}^*, \mathsf{pk}^*_s, \mathsf{sk}^*_s, \mathsf{seed}^*_e)\) from its challenger. It then perfectly simulates Game \(G_0\) for \(\mathcal{A}\), except that \(\mathcal{F}\) first guesses the identity of \(\pi\).actor uniformly from the \(N\) users and guesses the session \(\pi', \pi\) uniformly from the \(S\) sessions. Notably, the probability that \(\mathcal{F}\) guesses both correctly is \(1/(NS^2)\). Adversary \(\mathcal{F}\) then sets \((\mathsf{pk}^*_s, \mathsf{sk}^*_s)\) as the long-term key pair of \(\pi\).actor, and embeds \((\mathsf{cpk}_B = \mathsf{cpk}^*, \mathsf{seed}_B = \mathsf{seed}^*_e)\) in session \(\pi\). \
  Next, \(\mathcal{F}\) outputs the composite public key \(\mathsf{cpk}'_B\) in session \(\pi'\) and forwards it to its challenger. Upon receiving the corresponding \((\mathsf{ct}', K')\) from the challenger, \(\mathcal{F}\) continues the simulation by embedding \((\mathsf{ct}_B = \mathsf{ct}', \mathsf{K}_B = K')\) into session \(\pi'\). Finally, when session \(\pi\) receives a ciphertext \(\mathsf{ct}'_B\), \(\mathcal{F}\) outputs \(\mathsf{ct}'_B\) to its challenger. If the event \([\mathsf{COLL} : \text{Case 1}]\) occurs, then \(\mathsf{cpk}'_B \ne \mathsf{cpk}^*\) and \(\mathsf{Decaps}_{\mathsf{AFS}}(\mathsf{csk}^*, \mathsf{ct}'_B) = \mathsf{K}_B\). Hence, adversary \(\mathcal{F}\) wins the \(\mathsf{Key}\text{-}\mathsf{Coll}\) game, and we have \(\Pr[\mathsf{COLL} : \text{Case 1}] \le NS^2 \cdot \mathsf{Adv}^{\mathsf{Key}\text{-}\mathsf{Coll}}_{\mathsf{AFS}\text{-}\mathsf{KEM}}(\mathcal{F})\).
- **Case 2:** \(\pi'.\mathsf{cpk}_B = \pi.\mathsf{cpk}_B\) but \(\pi'.\mathsf{ct}_B \ne \pi.\mathsf{ct}_B\). We again construct an adversary \(\mathcal{F}\) against the \(\mathsf{Key}\text{-}\mathsf{Coll}\) game for AFS-KEM as follows. Adversary \(\mathcal{F}\)<sup>23</sup> chooses \(g = 3\) and receives a tuple \((\mathsf{cpk}^*, \mathsf{pk}^*_s, \mathsf{sk}^*_s, \mathsf{seed}^*_e, K^*, \mathsf{ct}^*)\) from its challenger. \
  As before, \(\mathcal{F}\) guesses the identity of \(\pi\).actor uniformly from the \(N\) users and guesses the session \(\pi', \pi\) uniformly from the \(S\) sessions, with success probability \(1/(NS^2)\). It sets \((\mathsf{pk}^*_s, \mathsf{sk}^*_s)\) as the long-term key pair of \(\pi\).actor, sets \(\mathsf{cpk}_B = \mathsf{cpk}^*, \mathsf{seed}_B = \mathsf{seed}^*_e\) in session \(\pi\), and embeds \(\mathsf{K}_B = K^*, \mathsf{ct}_B = \mathsf{ct}^*\) into session \(\pi'\). When session \(\pi\) receives a ciphertext \(\mathsf{ct}'_B \ne \mathsf{ct}^*\), adversary \(\mathcal{F}\) outputs \(\mathsf{ct}'_B\) to its challenger. If the event \([\mathsf{COLL} : \text{Case 2}]\) occurs, then \(\mathsf{Decaps}_{\mathsf{AFS}}(\mathsf{csk}^*, \mathsf{ct}'_B) = K^*\), and thus \(\mathcal{F}\) wins the \(\mathsf{Key}\text{-}\mathsf{Coll}\) game. Therefore, \(\Pr[\mathsf{COLL} : \text{Case 2}] \le NS^2 \cdot \mathsf{Adv}^{\mathsf{Key}\text{-}\mathsf{Coll}}_{\mathsf{AFS}\text{-}\mathsf{KEM}}(\mathcal{F})\).

Combining the two subcases, we obtain \(\Pr[\mathsf{COLL} : \pi.\mathsf{role} = \mathsf{Resp}] \le 2NS^2 \cdot \mathsf{Adv}^{\mathsf{Key}\text{-}\mathsf{Coll}}_{\mathsf{AFS}\text{-}\mathsf{KEM}}(\mathcal{F})\). By a symmetric analysis, the same bound holds for the case \(\pi\).role = Init, that is, \(\Pr[\mathsf{COLL} : \pi.\mathsf{role} = \mathsf{Init}] \le 2NS^2 \cdot \mathsf{Adv}^{\mathsf{Key}\text{-}\mathsf{Coll}}_{\mathsf{AFS}\text{-}\mathsf{KEM}}(\mathcal{F})\). Therefore, we have

\[
\left\lvert \mathsf{Adv}^{G_0}(\mathcal{A}) - \mathsf{Adv}^{G_1}(\mathcal{A}) \right\rvert \le 4NS^2 \cdot \mathsf{Adv}^{\mathsf{Key}\text{-}\mathsf{Coll}}_{\mathsf{AFS}\text{-}\mathsf{KEM}}(\mathcal{F}).
\]

**Game \(G_2\) (KEM Correctness).** In this game, we define the event \(\mathsf{ERR}_1\) to occur if the decapsulation of \(\mathsf{ct}_A\) (resp. \(\mathsf{ct}_B\)) in \(\pi'\) (if it exists) when \(\pi\).role = Resp (resp. when \(\pi\).role = Init) does not equal the corresponding encapsulated key. Moreover, if \(\pi'\) is further to be a PartialMatch session of \(\pi\), we define

<sup>23</sup> For simplicity, we reuse the notation \(\mathcal{F}\) for the adversary.

<!-- PDF page 85 -->

the event \(\mathsf{ERR}_2\) to occur if the decapsulation of \(\mathsf{ct}_B\) (resp. \(\mathsf{ct}_A\)) in \(\pi'\) (if it exists) when \(\pi\).role = Resp (resp. when \(\pi\).role = Init) does not equal the corresponding encapsulated key.

We first bound \(\Pr[\mathsf{ERR}_1]\) using the \(\delta\)-correctness of AFS-KEM. The reduction guesses the identity of \(\pi'\).actor and the sessions \(\pi\) and \(\pi'\) uniformly at random, with success probability at least \(1/(NS^2)\), and embeds the \(\delta\)-correctness experiment into the corresponding KEM instance \((\mathsf{cpk}_A, \mathsf{ct}_A)\) (resp. \((\mathsf{cpk}_B, \mathsf{ct}_B)\)) of \(\pi\) and \(\pi'\) when \(\pi\).role = Resp (resp. when \(\pi\).role = Init). Since AFS-KEM is \(\delta\)-correct, it follows that \(\Pr[\mathsf{ERR}_1] \le NS^2\delta\). A similar analysis applies to \(\mathsf{ERR}_2\), yielding \(\Pr[\mathsf{ERR}_2] \le NS^2\delta\). By a union bound, games \(G_{A2}\) and \(G_{A3}\) differ with probability at most \(2NS^2\delta\). Therefore,

\[
\left\lvert \mathsf{Adv}^{G_2}(\mathcal{A}) - \mathsf{Adv}^{G_3}(\mathcal{A}) \right\rvert \le 2NS^2\delta.
\]

**Game \(G_3\) (Guessing \(\pi^{\mathsf{Test}}\).peer, \(\pi^{\mathsf{Test}}\)).** In game \(G_2\), we first guess the peer identity of the test session, and further guess the test session \(\pi^{\mathsf{Test}}\). If either guess is incorrect, the game is aborted. Concretely, we sample \(P^*\) uniformly from the \(N\) parties, and sample one session instance \(\pi\) uniformly from the at most \(S\) sessions. If the guess is incorrect (i.e., \(P^* \ne \pi^{\mathsf{Test}}\).peer or \(\pi \ne \pi^{\mathsf{Test}}\)), the game is aborted. The probability of guessing correctly is \(1/(NS)\), therefore

\[
\mathsf{Adv}^{G_2}(\mathcal{A}) \le NS \cdot \mathsf{Adv}^{G_3}(\mathcal{A}).
\]

**Game \(G_4\) (New win condition).** In this game, we change the condition for the adversary to win. An instance of \(G_4\) is won by the adversary \(\mathcal{A}\) if and only if the tested session \(\pi\) accepts and nothing makes the instance of the game invalid (as per the conditions of \(G_3\)). We stop the game at the moment when \(\pi\) accepts. Note that in \(G_4\), the Test query is not requested for \(\pi\), and in all valid instances and \(P^*\) remains uncorrupted. It is evident that any adversary that wins the game \(G_3\) must also win the game \(G_4\). Thus, we have

\[
\mathsf{Adv}^{G_3}(\mathcal{A}) \le \mathsf{Adv}^{G_4}(\mathcal{A}).
\]

**Game \(G_5\) (Random \(\mathsf{K}_A\) or \(\mathsf{K}_B\)).** In this game, we replace the KEM key \(\mathsf{K}_A\) (resp. \(\mathsf{K}_B\)) if \(\pi\).role = Resp (resp. if \(\pi\).role = Init) in the tested session \(\pi\) with an independently uniform key \(\tilde{k} \xleftarrow{\$} \mathcal{K}\). Recall that \(\pi'\) denotes the (unique, if it exists) session such that \((\pi'.\mathsf{cpk}_A, \pi'.\mathsf{ct}_A) = (\pi.\mathsf{cpk}_A, \pi.\mathsf{ct}_A)\) (resp. \((\pi'.\mathsf{cpk}_B, \pi'.\mathsf{ct}_B) = (\pi.\mathsf{cpk}_B, \pi.\mathsf{ct}_B)\)) if \(\pi\).role = Resp (resp. if \(\pi\).role = Init). If such \(\pi'\) exists, we also replace the corresponding KEM key \(\mathsf{K}_A\) (resp. \(\mathsf{K}_B\)) in \(\pi'\) with the same key \(\tilde{k}\).

For any adversary \(\mathcal{A}\) that can distinguish \(G_4\) from \(G_5\), we construct an adversary \(\mathcal{B}_3\) against the IND-LCK-SCCA security of AFS-KEM. Adversary \(\mathcal{B}_3\) first receives \(\mathsf{pk}^*_s\) from its challenger, sets \(\mathsf{pk}^*_s\) as the long-term public key of \(P^*\), and generates long-term key pairs \((\mathsf{pk}_U, \mathsf{sk}_U)\) honestly for all other parties. It then simulates the view of \(\mathcal{A}\) as in \(G_5\), except for the following changes.

- For each session \(\hat{\pi}\) of \(P^*\) with \(\hat{\pi}\).role = Init (resp. Resp), \(\mathcal{B}_3\) independently queries \(\mathcal{O}^{\mathsf{EKeyGen}}\) to obtain a fresh tuple \((\mathsf{cpk}, \mathsf{pk}_e, \mathsf{sk}_e, \mathsf{seed})\) for the session, and sets \(\mathsf{cpk}_A = \mathsf{cpk}\) (resp. \(\mathsf{cpk}_B = \mathsf{cpk}\)). When tested session \(\pi\) receives the corresponding composite public key \(\mathsf{cpk}'\), \(\mathcal{B}_3\) sets \(\mathsf{cpk}^* = \mathsf{cpk}'\) and forwards it to its challenger. After \(\mathcal{B}_3\) receives \((\mathsf{pk}^*_s, \mathsf{ct}^*, \mathsf{K}^*_b)\) from its challenger, it embeds \(\mathsf{ct}_A = \mathsf{ct}^*\) (resp. \(\mathsf{ct}_B = \mathsf{ct}^*\)) into the tested session \(\pi\) if \(\pi\).role = Resp (resp. \(\pi\).role = Init), and uses \(\mathsf{K}^*_b\) as the corresponding KEM key \(\mathsf{K}_A\) (resp. \(\mathsf{K}_B\)) in \(\pi\). If the \(\pi'\) session exists, then \(\mathcal{B}_3\) also sets \(\mathsf{K}^*_b\) as the corresponding KEM key \(\mathsf{K}_A\) (resp. \(\mathsf{K}_B\)) in \(\pi'\) if \(\pi\).role = Resp (resp. \(\pi\).role = Init). \
  Moreover, when \(P^*\) receives a KEM ciphertext \(\mathsf{ct}\) for a session \(\hat{\pi} \ne \pi'\), the adversary \(\mathcal{B}_3\) queries the corresponding decryption oracle \(\mathcal{O}^{\mathsf{Dec}}(\mathsf{cpk}, \mathsf{ct})\), where \(\mathsf{cpk}\) is the composite public key embedded into session \(\hat{\pi}\) via \(\mathcal{O}^{\mathsf{EKeyGen}}\), to obtain the KEM key \(\mathsf{K}_A\) (resp. \(\mathsf{K}_B\)) if \(\hat{\pi}\).role = Init (resp. \(\hat{\pi}\).role = Resp). It then continues the simulation of session \(\hat{\pi}\) honestly.
- When \(\pi\) receives \((\mathsf{id}_{P^*}, \mathsf{c}^{P^*}_{\mathsf{seed}})\), \(\mathcal{B}_3\) decrypts \(\mathsf{c}^{P^*}_{\mathsf{seed}}\) using \(\mathsf{K}^*_b\) to obtain \(\mathsf{seed}_{P^*}\) and outputs \(\mathsf{seed}_{P^*}\) to its challenger. Since \(\pi\) is an accepted session, we have \(\mathsf{CA}_{\mathsf{Verf}}(\mathsf{id}_{P^*}, \mathsf{pk}'_{P^*}) = 1\), where \(\mathsf{pk}'_{P^*} \leftarrow \mathsf{ExtractPK}(\mathsf{cpk}', \mathsf{pk}^{P^*}_e)\) and \((\mathsf{pk}^{P^*}_e, \cdot) = \mathsf{EKeyGen}_{\mathsf{c}}(\mathsf{cpk}', \mathsf{seed}_{P^*})\). Therefore, \(\mathsf{pk}'_{P^*} = \mathsf{pk}^*_s\) and \(\mathsf{seed}_{P^*}\) is a valid output for \(\mathcal{B}_3\).

When \(b = 0\), adversary \(\mathcal{B}_3\) perfectly simulates Game \(G_4\), i.e., \(\Pr[\mathcal{B}_3 \Rightarrow 1 : b = 0] = \Pr[G_4^{\mathcal{A}} \Rightarrow 1]\). When \(b = 1\), \(\mathcal{B}_3\) perfectly simulates \(G_5\), i.e., \(\Pr[\mathcal{B}_3 \Rightarrow 1 : b = 1] = \Pr[G_5^{\mathcal{A}} \Rightarrow 1]\). Therefore,

\[
\left\lvert \mathsf{Adv}^{G_4}(\mathcal{A}) - \mathsf{Adv}^{G_5}(\mathcal{A}) \right\rvert \le 2\mathsf{Adv}^{\mathsf{IND}\text{-}\mathsf{LCK}\text{-}\mathsf{SCCA}}_{\mathsf{AFS}\text{-}\mathsf{KEM}}(\mathcal{B}_3).
\]

<!-- PDF page 86 -->

**Game \(G_6\) (Random \(\mathsf{K}_{\mathsf{SESSION}}\), \(\mathsf{K}^{A}_{\mathsf{ENC}}\), \(\mathsf{K}^{B}_{\mathsf{ENC}}\)).** In this game, we replace the keys \(\mathsf{K}_{\mathsf{SESSION}}\), \(\mathsf{K}^{A}_{\mathsf{ENC}}\), \(\mathsf{K}^{B}_{\mathsf{ENC}}\) in the session \(\pi\) with independently sampled uniform keys \(\hat{\mathsf{K}}_{\mathsf{SESSION}}\), \(\hat{\mathsf{K}}^{A}_{\mathsf{ENC}}\), \(\hat{\mathsf{K}}^{B}_{\mathsf{ENC}}\), respectively. If \(\pi'\) exists and is the PartialMatch session of \(\pi\), we use the same uniform keys \(\hat{\mathsf{K}}_{\mathsf{SESSION}}\), \(\hat{\mathsf{K}}^{A}_{\mathsf{ENC}}\), \(\hat{\mathsf{K}}^{B}_{\mathsf{ENC}}\) as in \(\pi\). Otherwise, if \(\pi'\) exists but is not a PartialMatch session of \(\pi\), we use independently sampled uniform keys \(\overline{\mathsf{K}}_{\mathsf{SESSION}}\), \(\overline{\mathsf{K}}^{A}_{\mathsf{ENC}}\), \(\overline{\mathsf{K}}^{B}_{\mathsf{ENC}}\) in \(\pi'\). Notably, after Game \(G_1\), if \(\pi'\) exists but is not a PartialMatch session of \(\pi\), then we must have \((\pi'.\mathsf{cpk}_B, \pi'.\mathsf{ct}_B) \ne (\pi.\mathsf{cpk}_B, \pi.\mathsf{ct}_B)\) (resp. \((\pi'.\mathsf{cpk}_A, \pi'.\mathsf{ct}_A) \ne (\pi.\mathsf{cpk}_A, \pi.\mathsf{ct}_A)\)), but \(\pi.\mathsf{K}_B \ne \pi'.\mathsf{K}_B\) (resp. \(\pi.\mathsf{K}_A \ne \pi'.\mathsf{K}_A\)) when \(\pi\).role = Resp (resp. \(\pi\).role = Init).

For any adversary \(\mathcal{A}\) that can distinguish \(G_5\) from \(G_6\), we construct an adversary \(\mathcal{Z}\) against the dual-PRF security of the underlying PRF. Adversary \(\mathcal{Z}\) is given oracle access to \(O_b(\cdot)\), where \(O_0\) implements the real PRF and \(O_1\) implements a uniformly random function. Adversary \(\mathcal{Z}\) simulates the view of \(\mathcal{A}\) exactly as in Game \(G_5\), except that it computes \((\mathsf{K}_{\mathsf{SESSION}}, \mathsf{K}^{A}_{\mathsf{ENC}}, \mathsf{K}^{B}_{\mathsf{ENC}})\) for the sessions \(\pi\) and \(\pi'\) (if it exists) by querying its oracle \(O_b(\mathsf{K}_B)\) (resp. \(O_b(\mathsf{K}_A)\)) if \(\pi\).role = Resp (resp. \(\pi\).role = Init). When \(b = 0\), the oracle \(O_0\) corresponds to the real PRF, and the simulation is identical to Game \(G_5\). When \(b = 1\), the oracle \(O_1\) is a truly random function, and the simulation is identical to Game \(G_6\). Thus, \(\Pr[\mathcal{Z} \Rightarrow 1 \mid b = 0] = \Pr[G_5^{\mathcal{A}} \Rightarrow 1]\) and \(\Pr[\mathcal{Z} \Rightarrow 1 \mid b = 1] = \Pr[G_6^{\mathcal{A}} \Rightarrow 1]\) Therefore, we obtain

\[
\left\lvert \mathsf{Adv}^{G_5}(\mathcal{A}) - \mathsf{Adv}^{G_6}(\mathcal{A}) \right\rvert \le \mathsf{Adv}^{\mathsf{dual}\text{-}\mathsf{PRF}}_{\mathsf{PRF}}(\mathcal{Z}).
\]

**Game \(G_7\) (PartialMatch session).** In this game, we define \(\mathsf{BAD}\) as the event that the PartialMatch session \(\pi^{\mathsf{Match}}\) of the test session \(\pi\) does not exist. If \(\mathsf{BAD}\) occurs, we abort the game immediately. At this point, whenever the \(\mathsf{FM}_5 \lor \mathsf{FM}_6\) event occurs, the game aborts. Therefore,

\[
\mathsf{Adv}^{G_7}(\mathcal{A}) = 0.
\]

It is evident that \(\left\lvert \mathsf{Adv}^{G_6}(\mathcal{A}) - \mathsf{Adv}^{G_7}(\mathcal{A}) \right\rvert \le \Pr[\mathsf{BAD} : G_6]\). We next analyze \(\Pr[\mathsf{BAD} : G_6]\). In \(G_6\), the keys \(\hat{\mathsf{K}}^{A}_{\mathsf{ENC}}\) and \(\hat{\mathsf{K}}^{B}_{\mathsf{ENC}}\) of the tested session \(\pi\) are uniform from the adversary's view. Since \(\pi\) accepts without any FirstMatch session, these keys are never used in any other session. Therefore, \(\mathsf{seed}'_A = \hat{\mathsf{K}}^{A}_{\mathsf{ENC}} \oplus \mathsf{c}^{A}_{\mathsf{seed}}\) (resp. \(\mathsf{seed}'_B = \hat{\mathsf{K}}^{B}_{\mathsf{ENC}} \oplus \mathsf{c}^{B}_{\mathsf{seed}}\)) computed in \(\pi\) is uniform from the adversary's view when \(\pi\).role = Resp (resp. \(\pi\).role = Init).

We first consider the case \(\pi\).role = Resp. We construct an adversary \(\mathcal{D}\) against the RSPK-Bind security of AFS-KEM as follows. Adversary \(\mathcal{D}\) receives \((\mathsf{pk}^*_s, \mathsf{sk}^*_s)\) and perfectly simulates Game \(G_6\) for \(\mathcal{A}\), except that it sets \(\mathsf{pk}_{P^*} = \mathsf{pk}^*_s\). It outputs the composite public key \(\mathsf{cpk}_A\) in session \(\pi\) to its challenger. After receiving \(\mathsf{seed}_e\) from the challenger, \(\mathcal{D}\) defines \(\mathsf{K}^{A}_{\mathsf{ENC}} = \mathsf{seed}_e \oplus \mathsf{c}^{A}_{\mathsf{seed}}\), where \(\mathsf{c}^{A}_{\mathsf{seed}}\) is received in \(\pi\). Let \((\mathsf{pk}'_e, \mathsf{sk}'_e) \leftarrow \mathsf{EKeyGen}_c(\mathsf{cpk}_A, \mathsf{seed}_e)\) and \(\mathsf{pk}'_s \leftarrow \mathsf{ExtractPK}(\mathsf{cpk}_A, \mathsf{pk}'_e)\). Since \(\mathsf{CA}_{\mathsf{Verf}}(\mathsf{id}_{P^*}, \mathsf{pk}'_s) = 1\) and \(\mathsf{pk}_{P^*} = \mathsf{pk}^*_s\), we have \(\mathsf{pk}'_s = \mathsf{pk}^*_s\) by the security of CA. Therefore, if the \(\mathsf{BAD}\) event occurs in this case, then \(\mathcal{D}\) wins the RSPK-Bind game.

The analysis case \(\pi\).role = Init is similar. In this case, \(\mathcal{D}\) outputs the composite public key \(\mathsf{cpk}_B\) in session \(\pi\) to its challenger. After receiving \(\mathsf{seed}_e\) from the challenger, \(\mathcal{D}\) defines \(\mathsf{K}^{B}_{\mathsf{ENC}} = \mathsf{seed}_e \oplus \mathsf{c}^{B}_{\mathsf{seed}}\), where \(\mathsf{c}^{B}_{\mathsf{seed}}\) is received in \(\pi\). Let \((\mathsf{pk}'_e, \mathsf{sk}'_e) \leftarrow \mathsf{EKeyGen}_c(\mathsf{cpk}_B, \mathsf{seed}_e)\) and \(\mathsf{pk}'_s \leftarrow \mathsf{ExtractPK}(\mathsf{cpk}_B, \mathsf{pk}'_e)\). Again, since \(\mathsf{CA}_{\mathsf{Verf}}(\mathsf{id}_{P^*}, \mathsf{pk}'_s) = 1\) and \(\mathsf{pk}_{P^*} = \mathsf{pk}^*_s\), we have \(\mathsf{pk}'_s = \mathsf{pk}^*_s\) by the security of CA. Therefore, if the \(\mathsf{BAD}\) event occurs in this case, then \(\mathcal{D}\) wins the RSPK-Bind game. Consequently, \(\Pr[\mathsf{BAD} : G_6] \le 2\,\mathsf{Adv}^{\mathsf{RSPK}\text{-}\mathsf{Bind}}_{\mathsf{AFS}\text{-}\mathsf{KEM}}(\mathcal{D})\). Thus,

\[
\left\lvert \mathsf{Adv}^{G_6}(\mathcal{A}) - \mathsf{Adv}^{G_7}(\mathcal{A}) \right\rvert \le 2\,\mathsf{Adv}^{\mathsf{RSPK}\text{-}\mathsf{Bind}}_{\mathsf{AFS}\text{-}\mathsf{KEM}}(\mathcal{D}).
\]

Combining all the bounds derived above completes the proof. \(\square\)

**Lemma 11.2.** With the notations and assumptions of the proof of Theorem 9.3, and with PRF modeled as a random oracle \(\mathsf{G}\) to which the adversary makes at most \(q_{\mathsf{G}}\) queries, there exist adversaries \(\mathcal{B}_2\), \(\mathcal{C}\), \(\mathcal{D}\), and \(\mathcal{F}\), running in time comparable to that of \(\mathcal{A}\), such that

\[
\begin{aligned}
\mathsf{Adv}^{\mathsf{FM}_3\text{-}\mathsf{KS}}_{\mathsf{pMAKE}}(\mathcal{A}) \le{}& 2NS^2\left(2\,\mathsf{Adv}^{\mathsf{IND}\text{-}\mathsf{ECPA}}_{\mathsf{AFS}\text{-}\mathsf{KEM}}(\mathcal{B}_2) + \frac{q_{\mathsf{G}}}{\lvert\mathcal{K}\rvert}\right) + 4NS^2\delta + 4NS^3 \cdot \mathsf{Adv}^{\mathsf{Key}\text{-}\mathsf{Coll}}_{\mathsf{AFS}\text{-}\mathsf{KEM}}(\mathcal{F}) \\
&+ 4N^2S^2 \cdot \mathsf{Adv}^{\mathsf{RSPK}\text{-}\mathsf{Bind}}_{\mathsf{AFS}\text{-}\mathsf{KEM}}(\mathcal{D}) + 4N(N+1)(N+2)S^2 \cdot \mathsf{Adv}^{\mathsf{SPK}\text{-}\mathsf{Bind}}_{\mathsf{AFS}\text{-}\mathsf{KEM}}(\mathcal{C}).
\end{aligned}
\]

\[
\begin{aligned}
\mathsf{Adv}^{\mathsf{FM}_4\text{-}\mathsf{KS}}_{\mathsf{pMAKE}}(\mathcal{A}) \le{}& 2NS^2\left(2\,\mathsf{Adv}^{\mathsf{IND}\text{-}\mathsf{ECPA}}_{\mathsf{AFS}\text{-}\mathsf{KEM}}(\mathcal{B}_2) + \frac{q_{\mathsf{G}}}{\lvert\mathcal{K}\rvert}\right) + 4NS^2\delta + 4NS^3 \cdot \mathsf{Adv}^{\mathsf{Key}\text{-}\mathsf{Coll}}_{\mathsf{AFS}\text{-}\mathsf{KEM}}(\mathcal{F}) \\
&+ 4N^2S^2 \cdot \mathsf{Adv}^{\mathsf{RSPK}\text{-}\mathsf{Bind}}_{\mathsf{AFS}\text{-}\mathsf{KEM}}(\mathcal{D}) + 4N(N+1)(N+2)S^2 \cdot \mathsf{Adv}^{\mathsf{SPK}\text{-}\mathsf{Bind}}_{\mathsf{AFS}\text{-}\mathsf{KEM}}(\mathcal{C}).
\end{aligned}
\]

<!-- PDF page 87 -->

*Proof.* We provide a unified analysis for Case \(\mathsf{FM}_3\) and Case \(\mathsf{FM}_4\), as their proofs are essentially identical. We assume that the tested session satisfies \(\mathsf{FM}_3 \lor \mathsf{FM}_4\); otherwise, the adversary trivially loses the game. In particular, it holds that \(\mathsf{Adv}_{\mathsf{pMAKE}}^{\mathsf{FM}_3\text{-}\mathsf{KS}}(\mathcal{A}) \le \mathsf{Adv}_{\mathsf{pMAKE}}^{(\mathsf{FM}_3 \lor \mathsf{FM}_4)\text{-}\mathsf{KS}}(\mathcal{A})\) and \(\mathsf{Adv}_{\mathsf{pMAKE}}^{\mathsf{FM}_4\text{-}\mathsf{KS}}(\mathcal{A}) \le \mathsf{Adv}_{\mathsf{pMAKE}}^{(\mathsf{FM}_3 \lor \mathsf{FM}_4)\text{-}\mathsf{KS}}(\mathcal{A})\).

**Game \(G_0\).** This game corresponds to the original game defining \(\mathsf{Adv}_{\mathsf{pMAKE}}^{(\mathsf{FM}_3 \lor \mathsf{FM}_4)\text{-}\mathsf{KS}}(\mathcal{A})\). Thus,

\[
\mathsf{Adv}_{\mathsf{pMAKE}}^{(\mathsf{FM}_3 \lor \mathsf{FM}_4)\text{-}\mathsf{KS}}(\mathcal{A}) = \mathsf{Adv}^{G_0}(\mathcal{A}).
\]

**Case Distinction.** Let \(\pi\) denote the tested session and let \(\pi'\) denote its (unique) PartialMatch session. We further write \(\pi^{\mathsf{Init}}\) and \(\pi^{\mathsf{Resp}}\) to denote the initiator and responder sessions among \(\{\pi, \pi'\}\), respectively. Next, we consider the following two cases in Game \(G_0\). Case A (denoted by \(G_A\)): the adversary never issues \(\mathsf{RevealEph}(\pi^{\mathsf{Init}})\). Case B (denoted by \(G_B\)): the adversary never issues \(\mathsf{RevealEph}(\pi^{\mathsf{Resp}})\). Accordingly, we can bound the adversary's success probability by

\[
\mathsf{Adv}^{G_0}(\mathcal{A}) \le \mathsf{Adv}^{G_A}(\mathcal{A}) + \mathsf{Adv}^{G_B}(\mathcal{A}).
\]

## Case A: the adversary never issues \(\mathsf{RevealEph}(\pi^{\mathsf{Init}})\).

**Game \(G_{A1}\) (KEM Correctness).** In this game, we define \(\mathsf{ERR}_1\) as the event that the decapsulation of \(\mathsf{ct}_A\) in \(\pi^{\mathsf{Init}}\) does not equal the corresponding encapsulated key, and define \(\mathsf{ERR}_2\) analogously for \(\mathsf{ct}_B\) in \(\pi^{\mathsf{Resp}}\). If either event occurs, we abort. We bound \(\Pr[\mathsf{ERR}_1]\) by the \(\delta\)-correctness of AFS-KEM. The reduction randomly guesses \(\pi^{\mathsf{Init}}\), \(\pi^{\mathsf{Resp}}\), and \(\pi^{\mathsf{Init}}\).actor, with success probability at least \(1/(NS^2)\), and embeds the correctness-failure experiment into \((\mathsf{cpk}_A, \mathsf{ct}_A)\). Hence \(\Pr[\mathsf{ERR}_1] \le NS^2\delta\). Similarly, \(\Pr[\mathsf{ERR}_2] \le NS^2\delta\). By a union bound, we have

\[
\left\lvert \mathsf{Adv}^{G_A}(\mathcal{A}) - \mathsf{Adv}^{G_{A1}}(\mathcal{A}) \right\rvert \le 2NS^2\delta.
\]

**Game \(G_{A2}\).** In this game, let \(\mathsf{K}_A^{\mathsf{Test}} = \pi^{\mathsf{Resp}}.\mathsf{K}_A\). We define the COLL event as the existence of a session \(\hat{\pi} \notin \{\pi, \pi'\}\) such that \(\hat{\pi}.\mathsf{K}_A = \mathsf{K}_A^{\mathsf{Test}}\). Game \(G_{A2}\) is identical to Game \(G_{A1}\), except that the game aborts whenever the COLL event occurs. Since Games \(G_{A1}\) and \(G_{A2}\) are identical unless the COLL event occurs, we have

\[
\left\lvert \mathsf{Adv}^{G_{A1}}(\mathcal{A}) - \mathsf{Adv}^{G_{A2}}(\mathcal{A}) \right\rvert \le \Pr[\mathsf{COLL} : G_{A1}].
\]

If the COLL event occurs, we consider the following two cases.

- **Case 1:** \(\hat{\pi}\).role = Init. We construct an adversary \(\mathcal{F}\) against the Key-Coll game for AFS-KEM as follows. Adversary \(\mathcal{F}\) first chooses \(g = 1\) and receives a tuple \((\mathsf{cpk}^*, \mathsf{pk}_s^*, \mathsf{sk}_s^*, \mathsf{seed}_e^*)\) from its challenger. Adversary \(\mathcal{F}\) guesses the sessions \(\hat{\pi}\), \(\pi^{\mathsf{Init}}\), and \(\pi^{\mathsf{Resp}}\) uniformly over the \(S\) sessions, and guesses \(\hat{\pi}\).actor uniformly over the \(N\) parties. The probability that \(\mathcal{F}\) guesses correctly is at least \(1/(NS^3)\).

  Adversary \(\mathcal{F}\) then perfectly simulates Game \(G_{A1}\) for \(\mathcal{A}\), except that it sets \((\mathsf{pk}_s^*, \mathsf{sk}_s^*)\) as the long-term key pair for \(\hat{\pi}\).actor and embeds \((\mathsf{cpk}_A, \mathsf{seed}_A) = (\mathsf{cpk}^*, \mathsf{seed}_e^*)\) into session \(\hat{\pi}\). It then outputs the \(\mathsf{cpk}_A\) received by \(\pi^{\mathsf{Resp}}\) to its challenger. After receiving \((\mathsf{ct}', K')\) from the challenger, \(\mathcal{F}\) embeds \((\mathsf{ct}_A = \mathsf{ct}', \mathsf{K}_A = K')\) into \(\pi^{\mathsf{Init}}\) and \(\pi^{\mathsf{Resp}}\). Finally, when session \(\hat{\pi}\) receives its ciphertext \(\mathsf{ct}_A'\), \(\mathcal{F}\) outputs \(\mathsf{ct}_A'\) to its challenger.

  Note that \(\mathcal{F}\) perfectly simulates Game \(G_{A1}\). If the event [\(\mathsf{COLL}\) : Case 1] occurs, then \(\mathsf{cpk} \ne \mathsf{cpk}^*\) since all honestly generated \(\mathsf{cpk}\) values are distinct, and \(\mathsf{Decaps}_{\mathsf{AFS}}(\mathsf{csk}^*, \mathsf{ct}_A') = K'\). Therefore, \(\mathcal{F}\) wins the Key-Coll game, and hence \(\Pr[\mathsf{COLL} : \text{Case 1}] \le NS^3 \cdot \mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{Key\text{-}Coll}}(\mathcal{F})\).
- **Case 2:** \(\hat{\pi}\).role = Resp. We again construct an adversary \(\mathcal{F}\) against the Key-Coll game for AFS-KEM as follows. Adversary \(\mathcal{F}\) first chooses \(g = 2\) and receives a tuple \((\mathsf{cpk}^*, \mathsf{pk}_s^*, \mathsf{sk}_s^*, \mathsf{seed}_e^*, K^*, \mathsf{ct}^*)\) from its challenger. It guesses the sessions \(\hat{\pi}\), \(\pi^{\mathsf{Init}}\), and \(\pi^{\mathsf{Resp}}\) uniformly over the \(S\) sessions, and guesses \(\pi^{\mathsf{Init}}\).actor uniformly over the \(N\) parties. The probability of guessing correctly is at least \(1/(NS^3)\). Adversary \(\mathcal{F}\) then perfectly simulates Game \(G_{A1}\) for \(\mathcal{A}\), except that it sets \((\mathsf{pk}_s^*, \mathsf{sk}_s^*)\) as the long-term key pair for \(\pi^{\mathsf{Init}}\).actor, embeds \((\mathsf{cpk}_A, \mathsf{seed}_A) = (\mathsf{cpk}^*, \mathsf{seed}_e^*)\) into session \(\pi^{\mathsf{Init}}\), and embeds \((\mathsf{ct}_A, \mathsf{K}_A) = (\mathsf{ct}^*, K^*)\) into session \(\pi^{\mathsf{Resp}}\). When session \(\hat{\pi}\) receives its composite public key \(\mathsf{cpk}_A'\), \(\mathcal{F}\)

<!-- PDF page 88 -->

forwards \(\mathsf{cpk}_A'\) to its challenger and receives \((\mathsf{ct}', K')\). It then embeds \((\mathsf{ct}_A = \mathsf{ct}', \mathsf{K}_A = K')\) into session \(\hat{\pi}\).

Adversary \(\mathcal{F}\) perfectly simulates Game \(G_{A1}\) for this case. If the event [\(\mathsf{COLL}\) : Case 2] occurs, then \(K' = K^*\). Thus, \(\mathcal{F}\) wins the Key-Coll game, and therefore \(\Pr[\mathsf{COLL} : \text{Case 2}] \le NS^3 \cdot \mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{Key\text{-}Coll}}(\mathcal{F})\).

Combining the two cases, we obtain

\[
\left\lvert \mathsf{Adv}^{G_{A1}}(\mathcal{A}) - \mathsf{Adv}^{G_{A2}}(\mathcal{A}) \right\rvert \le 2NS^3 \cdot \mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{Key\text{-}Coll}}(\mathcal{F}).
\]

**Game \(G_{A3}\) (Guessing \(\pi^{\mathsf{Test}}\), \(\pi^{\mathsf{PartialMatch}}\), and Actor).** In this game, we guess the test session \(\pi\), its corresponding PartialMatch session \(\pi'\), and the identity of \(\pi^{\mathsf{Init}}\).actor. Concretely, we sample two session instances \(\pi\) and \(\pi'\) uniformly from the \(S\) sessions, and sample a party \(P^*\) uniformly from the \(N\) parties. The game aborts if \(\pi \ne \pi^{\mathsf{Test}}\) or \(\pi' \ne \pi^{\mathsf{PartialMatch}}\), or \(\pi^{\mathsf{Test}}\).role = Init and \(P^* \ne \pi^{\mathsf{Test}}\).actor, or if \(\pi^{\mathsf{Test}}\).role = Resp and \(P^* \ne \pi^{\mathsf{PartialMatch}}\).actor. The probability of guessing correctly is \(1/(NS^2)\). Therefore,

\[
\mathsf{Adv}^{G_{A2}}(\mathcal{A}) \le NS^2 \cdot \mathsf{Adv}^{G_{A3}}(\mathcal{A}).
\]

**Game \(G_{A4}\) (Random \(\mathsf{K}_{\mathsf{SESSION}}, \mathsf{K}_{\mathsf{ENC}}^A, \mathsf{K}_{\mathsf{ENC}}^B\)).** In this game, we replace \(\mathsf{K}_{\mathsf{SESSION}}\), \(\mathsf{K}_{\mathsf{ENC}}^A\), and \(\mathsf{K}_{\mathsf{ENC}}^B\) in the guessed sessions \(\pi\) and \(\pi'\) with uniformly random values. Define QUERY as the event that \(\mathcal{A}\) queries \(\mathsf{G}\) on input \((\mathsf{K}_A^{\mathsf{Test}}, \mathsf{K}_B^{\mathsf{Test}})\), where \(\mathsf{K}_A^{\mathsf{Test}}\) and \(\mathsf{K}_B^{\mathsf{Test}}\) denote the encapsulated keys \(\mathsf{K}_A\) and \(\mathsf{K}_B\) in sessions \(\pi\) and \(\pi'\), respectively. Notably, after Game \(G_{A2}\), every other session \(\hat{\pi} \notin \{\pi, \pi'\}\) satisfies \(\hat{\pi}.\mathsf{K}_A \ne \mathsf{K}_A^{\mathsf{Test}}\). Then Games \(G_{A3}\) and \(G_{A4}\) are identical unless the event QUERY occurs, and we have

\[
\left\lvert \mathsf{Adv}^{G_{A3}}(\mathcal{A}) - \mathsf{Adv}^{G_{A4}}(\mathcal{A}) \right\rvert \le \Pr[\mathsf{QUERY} : G_{A4}].
\]

**Game \(G_{A5}\) (Abort on BAD).** In this game, we define the event BAD as follows. The event BAD occurs if either (i) the responder session \(\pi^{\mathsf{Resp}}\) accepts the session key but the tuple \((\mathsf{id}_A, \mathsf{c}_{\mathsf{seed}}^A)\) sent by \(\pi^{\mathsf{Init}}\) is different from \((\mathsf{id}_A', \mathsf{c}'^A_{\mathsf{seed}})\) received by \(\pi^{\mathsf{Resp}}\), or (ii) the initiator session \(\pi^{\mathsf{Init}}\) accepts the session key but \(\pi^{\mathsf{Resp}}\) is not the matching session of \(\pi^{\mathsf{Init}}\). If the event BAD occurs, we abort the game. Notably, after this game hop, \(\pi^{\mathsf{Resp}}\) accepts the session key only if it receives the honest third message from \(\pi^{\mathsf{Init}}\), and \(\pi^{\mathsf{Init}}\) accepts the session key only if \(\pi^{\mathsf{Resp}}\) is its matching session.

At this point, the session key \(\mathsf{K}_{\mathsf{SESSION}}\) of the tested session \(\pi\) is uniformly random from the adversary's view. Moreover, there may be one accepted session using the same session key, but such a session must be the matching session of \(\pi\). All session keys held by other accepted sessions are independent of \(\mathsf{K}_{\mathsf{SESSION}}\). Therefore,

\[
\mathsf{Adv}^{G_{A5}}(\mathcal{A}) = 0.
\]

Since Games \(G_{A4}\) and \(G_{A5}\) are identical unless the BAD event occurs, we have \(\left\lvert \mathsf{Adv}^{G_{A4}}(\mathcal{A}) - \mathsf{Adv}^{G_{A5}}(\mathcal{A}) \right\rvert \le \Pr[\mathsf{BAD} : G_{A4}]\). Similarly, \(\left\lvert \Pr[\mathsf{QUERY} : G_{A4}] - \Pr[\mathsf{QUERY} : G_{A5}] \right\rvert \le \Pr[\mathsf{BAD} : G_{A4}]\). Next, we analyze \(\Pr[\mathsf{BAD} : G_{A4}]\). We consider the following cases.

**Case 1:** The responder session \(\pi^{\mathsf{Resp}}\) accepts, but the tuple \((\mathsf{id}_A = P^*, \mathsf{c}_{\mathsf{seed}}^A)\) sent by \(\pi^{\mathsf{Init}}\) is different from the tuple \((\mathsf{id}_A', \mathsf{c}'^A_{\mathsf{seed}})\) received by \(\pi^{\mathsf{Resp}}\). We consider the following two subcases.

- **Case 1.a:** If \(\mathsf{id}_A \ne \mathsf{id}_A'\), we construct an adversary \(\mathcal{C}\) against the SPK-Bind security of AFS-KEM as follows. Adversary \(\mathcal{C}\) receives the challenge tuple \((\mathsf{cpk}^*, \mathsf{seed}_e^*, \mathsf{pk}_s^*, \mathsf{sk}_s^*, \overline{\mathsf{pk}}_s^*, \overline{\mathsf{sk}}_s^*)\) and perfectly simulates Game \(G_{A4}\) for \(\mathcal{A}\), except that it first guesses the \(\mathsf{id}_A'\) uniformly over the \(N\) parties. Notably, \(\mathcal{C}\) guesses correctly with probability at least \(1/N\). Then \(\mathcal{C}\) sets \(\mathsf{pk}_{\mathsf{id}_A} = \mathsf{pk}_s^*\) and \(\mathsf{pk}_{\mathsf{id}_A'} = \overline{\mathsf{pk}}_s^*\). Moreover, \(\mathcal{C}\) embeds \(\mathsf{seed}_A = \mathsf{seed}_e^*\) and \(\mathsf{cpk}_A = \mathsf{cpk}^*\) into the session \(\pi^{\mathsf{Init}}\). When \(\pi^{\mathsf{Resp}}\) receives \((\mathsf{id}_A', \mathsf{ct}_B, \mathsf{c}'^A_{\mathsf{seed}})\), \(\mathcal{C}\) honestly decrypts \(\mathsf{c}'^A_{\mathsf{seed}}\) and outputs the corresponding \(\mathsf{seed}_A'\) to its challenger. Let \((\mathsf{pk}_e^{A'}, \mathsf{sk}_e^{A'}) \leftarrow \mathsf{EKeyGen}_c(\mathsf{cpk}^*, \mathsf{seed}_A')\) and \(\mathsf{pk}_A' \leftarrow \mathsf{ExtractPK}(\mathsf{cpk}^*, \mathsf{pk}_e^{A'})\). Since \(\mathsf{CA}_{\mathsf{Verf}}(\mathsf{id}_A', \mathsf{pk}_A') = 1\) and \(\mathsf{pk}_{\mathsf{id}_A'} = \overline{\mathsf{pk}}_s^*\), we have \(\mathsf{pk}_A' = \overline{\mathsf{pk}}_s^*\). Therefore, if the BAD event occurs in this case and \(\mathcal{C}\) guesses correctly, then \(\mathcal{C}\) wins its static public-key binding game. Hence, \(\Pr[\mathsf{BAD} : \text{Case 1.a}] \le N \cdot \mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{SPK\text{-}Bind}}(\mathcal{C})\).

<!-- PDF page 89 -->

- **Case 1.b:** If \(\mathsf{id}_A = \mathsf{id}_A'\) and \(\mathsf{c}_{\mathsf{seed}}^A \ne \mathsf{c}'^A_{\mathsf{seed}}\), we also construct an adversary \(\mathcal{C}\) against the SPK-Bind security of AFS-KEM as follows. Adversary \(\mathcal{C}\) receives the challenge tuple \((\mathsf{cpk}^*, \mathsf{seed}_e^*, \mathsf{pk}_s^*, \mathsf{sk}_s^*, \overline{\mathsf{pk}}_s^*, \overline{\mathsf{sk}}_s^*)\) and perfectly simulates Game \(G_{A4}\) for \(\mathcal{A}\). \(\mathcal{C}\) then sets \(\mathsf{pk}_{\mathsf{id}_A} = \mathsf{pk}_s^*\) and embeds \(\mathsf{seed}_A = \mathsf{seed}_e^*\) and \(\mathsf{cpk}_A = \mathsf{cpk}^*\) into \(\pi^{\mathsf{Init}}\). When \(\pi^{\mathsf{Resp}}\) receives \((\mathsf{id}_A, \mathsf{ct}_B, \mathsf{c}'^A_{\mathsf{seed}})\), \(\mathcal{C}\) honestly decrypts \(\mathsf{c}'^A_{\mathsf{seed}}\) and outputs the corresponding \(\mathsf{seed}_A'\) to its challenger. Let \((\mathsf{pk}_e^{A'}, \mathsf{sk}_e^{A'}) \leftarrow \mathsf{EKeyGen}_c(\mathsf{cpk}^*, \mathsf{seed}_A')\) and \(\mathsf{pk}_A' \leftarrow \mathsf{ExtractPK}(\mathsf{cpk}^*, \mathsf{pk}_e^{A'})\). Since \(\mathsf{CA}_{\mathsf{Verf}}(\mathsf{id}_A, \mathsf{pk}_A') = 1\) and \(\mathsf{pk}_{\mathsf{id}_A} = \mathsf{pk}_s^*\), we have \(\mathsf{pk}_A' = \mathsf{pk}_s^*\). Moreover, since \(\mathsf{c}_{\mathsf{seed}}^A \ne \mathsf{c}'^A_{\mathsf{seed}}\) and the OTP key used to recover the seed is the same, we have \(\mathsf{seed}_A' \ne \mathsf{seed}_e^*\). Therefore, if the BAD event occurs in this case, then \(\mathcal{C}\) wins the static public-key binding game. Hence, \(\Pr[\mathsf{BAD} : \text{Case 1.b}] \le \mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{SPK\text{-}Bind}}(\mathcal{C})\).

**Case 2:** The initiator session \(\pi^{\mathsf{Init}}\) accepts but \(\pi^{\mathsf{Resp}}\) is not the matching session of \(\pi^{\mathsf{Init}}\). First, suppose that \(\pi^{\mathsf{Resp}}\) aborts, i.e., it does not accept its session key, and denote this event by [BAD : Case 2, abort]. Then the corresponding encryption key \(\hat{\mathsf{K}}_{\mathsf{ENC}}^B\) is uniform from the adversary's view and is never used in any other session. Thus, the value \(\mathsf{seed}_B' = \hat{\mathsf{K}}_{\mathsf{ENC}}^B \oplus \mathsf{c}_{\mathsf{seed}}^B\) computed in \(\pi^{\mathsf{Init}}\) is uniform from the adversary's view. In this case, we construct an adversary \(\mathcal{D}\) against the RSPK-Bind security of AFS-KEM as follows.

Adversary \(\mathcal{D}\) receives \((\mathsf{pk}_s^*, \mathsf{sk}_s^*)\) and perfectly simulates Game \(G_{A4}\) for \(\mathcal{A}\), except that it first guesses the peer identity \(B^*\) of \(\pi^{\mathsf{Init}}\), with success probability at least \(1/N\). Then \(\mathcal{D}\) sets \(\mathsf{pk}_{B^*} = \mathsf{pk}_s^*\) and outputs the composite public key \(\mathsf{cpk}_B\) in session \(\pi^{\mathsf{Init}}\) to its challenger. After receiving \(\mathsf{seed}_e\) from the challenger, \(\mathcal{D}\) defines \(\mathsf{K}_{\mathsf{ENC}}^B = \mathsf{seed}_e \oplus \mathsf{c}_{\mathsf{seed}}^B\), where \(\mathsf{c}_{\mathsf{seed}}^B\) is received in \(\pi^{\mathsf{Init}}\). Let \((\mathsf{pk}_e', \mathsf{sk}_e') \leftarrow \mathsf{EKeyGen}_c(\mathsf{cpk}_B, \mathsf{seed}_e)\) and \(\mathsf{pk}_s' \leftarrow \mathsf{ExtractPK}(\mathsf{cpk}_B, \mathsf{pk}_e')\). Since \(\pi^{\mathsf{Init}}\) accepts, the extracted public key is accepted for the peer identity \(B^*\), i.e., \(\mathsf{CA}_{\mathsf{Verf}}(\mathsf{id}_{B^*}, \mathsf{pk}_s') = 1\). Since \(\mathsf{pk}_{B^*} = \mathsf{pk}_s^*\), we have \(\mathsf{pk}_s' = \mathsf{pk}_s^*\) by the security of CA. Therefore, if the BAD event occurs in this case and \(\mathcal{D}\) guesses correctly, then \(\mathcal{D}\) wins the RSPK-Bind game. Consequently, \(\Pr[\mathsf{BAD} : \text{Case 2, abort}] \le N \cdot \mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{RSPK\text{-}Bind}}(\mathcal{D})\).

It remains to consider the case where \(\pi^{\mathsf{Resp}}\) accepts. In this case, BAD implies that the adversary has tampered with either the third or the fourth protocol message between \(\pi^{\mathsf{Init}}\) and \(\pi^{\mathsf{Resp}}\), but both sessions accept. Specifically, the tuple \((\mathsf{id}_A, \mathsf{c}_{\mathsf{seed}}^A, \mathsf{id}_B, \mathsf{c}_{\mathsf{seed}}^B)\) maintained by \(\pi^{\mathsf{Init}}\) differs from \((\mathsf{id}_A', \mathsf{c}'^A_{\mathsf{seed}}, \mathsf{id}_B', \mathsf{c}'^B_{\mathsf{seed}})\) maintained by \(\pi^{\mathsf{Resp}}\). We consider the following four subcases.

- **Case 2.a:** If \(\mathsf{id}_A \ne \mathsf{id}_A'\), then similarly to Case 1.a, we can construct an adversary \(\mathcal{C}\) against the SPK-Bind security of AFS-KEM such that \(\Pr[\mathsf{BAD} : \text{Case 2.a}] \le N \cdot \mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{SPK\text{-}Bind}}(\mathcal{C})\).
- **Case 2.b:** If \(\mathsf{id}_B \ne \mathsf{id}_B'\), then a similar SPK-Bind reduction to that in Case 1.a applies. Notably, in this case, the reduction needs to guess both \(\mathsf{id}_B\) and \(\mathsf{id}_B'\). Hence, \(\Pr[\mathsf{BAD} : \text{Case 2.b}] \le N^2 \cdot \mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{SPK\text{-}Bind}}(\mathcal{C})\).
- **Case 2.c:** If \(\mathsf{id}_A = \mathsf{id}_A'\) and \(\mathsf{c}_{\mathsf{seed}}^A \ne \mathsf{c}'^A_{\mathsf{seed}}\), then the same SPK-Bind reduction as in Case 1.b applies. Hence, \(\Pr[\mathsf{BAD} : \text{Case 2.c}] \le \mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{SPK\text{-}Bind}}(\mathcal{C})\).
- **Case 2.d:** If \(\mathsf{id}_B = \mathsf{id}_B'\) and \(\mathsf{c}_{\mathsf{seed}}^B \ne \mathsf{c}'^B_{\mathsf{seed}}\), then the same SPK-Bind reduction as in Case 1.b applies. Notably, in this case, the reduction needs to guess \(\mathsf{id}_B\). Hence, \(\Pr[\mathsf{BAD} : \text{Case 2.d}] \le N \cdot \mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{SPK\text{-}Bind}}(\mathcal{C})\).

For simplicity, we reuse the notation \(\mathcal{C}\) for the SPK-Bind reductions above. Combining the analysis for Case 1 and Case 2, we obtain \(\Pr[\mathsf{BAD} : G_{A4}] \le N \cdot \mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{RSPK\text{-}Bind}}(\mathcal{D}) + (N+1)(N+2) \cdot \mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{SPK\text{-}Bind}}(\mathcal{C})\). Therefore,

\[
\left\lvert \mathsf{Adv}^{G_{A4}}(\mathcal{A}) - \mathsf{Adv}^{G_{A5}}(\mathcal{A}) \right\rvert \le N \cdot \mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{RSPK\text{-}Bind}}(\mathcal{D}) + (N+1)(N+2) \cdot \mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{SPK\text{-}Bind}}(\mathcal{C}).
\]

\[
\left\lvert \Pr[\mathsf{QUERY} : G_{A4}] - \Pr[\mathsf{QUERY} : G_{A5}] \right\rvert \le N \cdot \mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{RSPK\text{-}Bind}}(\mathcal{D}) + (N+1)(N+2) \cdot \mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{SPK\text{-}Bind}}(\mathcal{C}).
\]

Recall that \(\mathsf{Adv}^{G_{A5}}(\mathcal{A}) = 0\). It remains to analyze \(\Pr[\mathsf{QUERY} : G_{A5}]\).

**Game \(G_{A6}\) (Randomized \(\mathsf{c}_{\mathsf{seed}}^A\)).** In this game, we modify the computation of \(\mathsf{c}_{\mathsf{seed}}^A = \mathsf{K}_{\mathsf{ENC}}^A \oplus \mathsf{seed}_A\) in \(\pi^{\mathsf{Init}}\) by replacing it with \(\hat{\mathsf{c}}_{\mathsf{seed}}^A = \mathsf{K}_{\mathsf{ENC}}^A \oplus \widehat{\mathsf{seed}}_A\), where \(\widehat{\mathsf{seed}}_A \leftarrow_{\$} \{0,1\}^\lambda\) is sampled uniformly and independently of \(\mathsf{seed}_A\). Importantly, after Game \(G_{A5}\), the responder session \(\pi^{\mathsf{Resp}}\) accepts the session key only if it receives the honest third message from \(\pi^{\mathsf{Init}}\); otherwise, it aborts. Since \(\mathsf{K}_{\mathsf{ENC}}^A\) is uniformly random and independent of the adversary's view in Game \(G_{A5}\), the values \(\mathsf{K}_{\mathsf{ENC}}^A \oplus \mathsf{seed}_A\) and \(\mathsf{K}_{\mathsf{ENC}}^A \oplus \widehat{\mathsf{seed}}_A\) are identically distributed from the adversary's view. Hence, Games \(G_{A5}\) and \(G_{A6}\)

<!-- PDF page 90 -->

are identical from the adversary's view. Therefore,

\[
\Pr[\mathsf{QUERY} : G_{A5}] = \Pr[\mathsf{QUERY} : G_{A6}].
\]

**Game \(G_{A7}\) (Random \(\mathsf{K}_A^{\mathsf{Test}}\)).** In this game, we replace the KEM key \(\mathsf{K}_A^{\mathsf{Test}}\) in \(\pi\) and \(\pi'\) with a uniformly random key. To bound \(\left\lvert \Pr[\mathsf{QUERY} : G_{A6}] - \Pr[\mathsf{QUERY} : G_{A7}] \right\rvert\), we construct an IND-ECPA adversary \(\mathcal{B}_2\) against AFS-KEM. Specifically, \(\mathcal{B}_2\) receives \((\mathsf{pk}_s^*, \mathsf{pk}_e^*, \mathsf{cpk}^*, \mathsf{sk}_s^*, \mathsf{ct}^*, \mathsf{K}_b^*)\) from its challenger. Adversary \(\mathcal{B}_2\) honestly simulates the view of \(\mathcal{A}\) as in Game \(G_{A6}\), using the party \(P^*\) guessed in Game \(G_{A3}\). It sets \(\mathsf{pk}_s^*\) as the public key of \(P^*\) and embeds \(\mathsf{cpk}_A = \mathsf{cpk}^*\) in \(\pi^{\mathsf{Init}}\) and \(\mathsf{ct}_A = \mathsf{ct}^*\) in \(\pi^{\mathsf{Resp}}\). Moreover, \(\mathcal{B}_2\) uses \(\mathsf{K}_b^*\) as the KEM key \(\mathsf{K}_A\) in both \(\pi\) and \(\pi'\). When \(b = 0\), \(\mathcal{B}_2\) perfectly simulates Game \(G_{A6}\), and when \(b = 1\), \(\mathcal{B}_2\) perfectly simulates Game \(G_{A7}\). That is, \(\Pr[\mathcal{B}_2 \Rightarrow 1 : b = 0] = \Pr[\mathsf{QUERY} : G_{A6}]\) and \(\Pr[\mathcal{B}_2 \Rightarrow 1 : b = 1] = \Pr[\mathsf{QUERY} : G_{A7}]\). Therefore,

\[
\left\lvert \Pr[\mathsf{QUERY} : G_{A6}] - \Pr[\mathsf{QUERY} : G_{A7}] \right\rvert \le 2\,\mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{IND\text{-}ECPA}}(\mathcal{B}_2).
\]

**Analysis of \(\Pr[\mathsf{QUERY} : G_{A7}]\).** In this game, the key \(\mathsf{K}_A^{\mathsf{Test}}\) is independent of \(\mathsf{ct}\) and \(\mathsf{cpk}\) in sessions \(\pi\) and \(\pi'\), and is uniformly random from the adversary's view. It follows that

\[
\Pr[\mathsf{QUERY} : G_{A7}] \le \frac{q_{\mathsf{G}}}{\lvert \mathcal{K} \rvert}.
\]

Combining all the bounds derived above completes the proof of Case A.

## Case B: the adversary never issues \(\mathsf{RevealEph}(\pi^{\mathsf{Resp}})\).

The analysis of Case B is analogous to that of Case A. We therefore only provide a proof sketch highlighting the differences.

**Game \(G_{B1}\) (KEM Correctness).** In this game, we abort if the decapsulation of \(\mathsf{ct}_A\) or \(\mathsf{ct}_B\) in \(\pi^{\mathsf{Init}}\) does not equal the corresponding encapsulated key. By an argument analogous to that for Game \(G_{A1}\), we obtain \(\left\lvert \mathsf{Adv}^{G_0}(\mathcal{A}) - \mathsf{Adv}^{G_{B1}}(\mathcal{A}) \right\rvert \le 2NS^2\delta\).

**Game \(G_{B2}\) (Key Collision).** In this game, let \(\mathsf{K}_B^{\mathsf{Test}} = \pi^{\mathsf{Resp}}.\mathsf{K}_B\). We define the event COLL as the existence of a session \(\hat{\pi} \notin \{\pi, \pi'\}\) such that \(\hat{\pi}.\mathsf{K}_B = \mathsf{K}_B^{\mathsf{Test}}\). Game \(G_{B2}\) is identical to Game \(G_{B1}\), except that it aborts whenever COLL occurs. By an argument analogous to that for Game \(G_{A2}\), we have \(\left\lvert \mathsf{Adv}^{G_{B1}}(\mathcal{A}) - \mathsf{Adv}^{G_{B2}}(\mathcal{A}) \right\rvert \le 2NS^3 \cdot \mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{Key\text{-}Coll}}(\mathcal{F})\).

**Game \(G_{B3}\) (Guessing \(\pi^{\mathsf{Test}}\), \(\pi^{\mathsf{PartialMatch}}\), and Actor).** In this game, we guess the test session \(\pi\), its corresponding PartialMatch session \(\pi'\), and the identity of \(\pi^{\mathsf{Resp}}\).actor. Concretely, we sample two session instances \(\pi\) and \(\pi'\) uniformly from the \(S\) sessions, and sample a party \(P^*\) uniformly from the \(N\) parties. The game aborts if \(\pi \ne \pi^{\mathsf{Test}}\) or \(\pi' \ne \pi^{\mathsf{PartialMatch}}\), or \(\pi^{\mathsf{Test}}\).role = Resp and \(P^* \ne \pi^{\mathsf{Test}}\).actor, or if \(\pi^{\mathsf{Test}}\).role = Init and \(P^* \ne \pi^{\mathsf{PartialMatch}}\).actor. Equivalently, \(P^*\) is a guess for \(\pi^{\mathsf{Resp}}\).actor. The probability of guessing correctly is \(1/(NS^2)\). Therefore,

\[
\mathsf{Adv}^{G_{B2}}(\mathcal{A}) \le NS^2 \cdot \mathsf{Adv}^{G_{B3}}(\mathcal{A}).
\]

**Game \(G_{B4}\) (Random \(\mathsf{K}_{\mathsf{SESSION}}, \mathsf{K}_{\mathsf{ENC}}^A, \mathsf{K}_{\mathsf{ENC}}^B\)).** This game applies the same modification as in Game \(G_{A4}\). Specifically, we replace \(\mathsf{K}_{\mathsf{SESSION}}\), \(\mathsf{K}_{\mathsf{ENC}}^A\), and \(\mathsf{K}_{\mathsf{ENC}}^B\) in the guessed sessions \(\pi\) and \(\pi'\) with independently sampled uniform values. Define QUERY as the event that \(\mathcal{A}\) queries \(\mathsf{G}\) on input \((\mathsf{K}_A^{\mathsf{Test}}, \mathsf{K}_B^{\mathsf{Test}})\), where \(\mathsf{K}_A^{\mathsf{Test}}\) and \(\mathsf{K}_B^{\mathsf{Test}}\) denote the encapsulated keys \(\mathsf{K}_A\) and \(\mathsf{K}_B\) in sessions \(\pi\) and \(\pi'\), respectively. Then Games \(G_{B3}\) and \(G_{B4}\) are identical unless QUERY occurs. Therefore, \(\left\lvert \mathsf{Adv}^{G_{B3}}(\mathcal{A}) - \mathsf{Adv}^{G_{B4}}(\mathcal{A}) \right\rvert \le \Pr[\mathsf{QUERY} : G_{B4}]\).

**Game \(G_{B5}\) (Abort on BAD).** This game applies the same modification as in Game \(G_{A5}\). We define the event BAD as follows. The event BAD occurs if either (i) the responder session \(\pi^{\mathsf{Resp}}\) accepts the session key but the tuple \((\mathsf{id}_A, \mathsf{c}_{\mathsf{seed}}^A)\) sent by \(\pi^{\mathsf{Init}}\) is different from \((\mathsf{id}_A', \mathsf{c}'^A_{\mathsf{seed}})\) received by \(\pi^{\mathsf{Resp}}\), or (ii) the initiator session \(\pi^{\mathsf{Init}}\) accepts the session key but \(\pi^{\mathsf{Resp}}\) is not the matching session of \(\pi^{\mathsf{Init}}\). If BAD occurs, the game aborts. By an argument analogous to that for Game \(G_{A5}\), we obtain \(\left\lvert \mathsf{Adv}^{G_{B4}}(\mathcal{A}) - \mathsf{Adv}^{G_{B5}}(\mathcal{A}) \right\rvert \le N \cdot \mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{RSPK\text{-}Bind}}(\mathcal{D}) + (N+1)(N+2) \cdot \mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{SPK\text{-}Bind}}(\mathcal{C})\). Similarly, \(\left\lvert \Pr[\mathsf{QUERY} : G_{B4}] - \Pr[\mathsf{QUERY} : G_{B5}] \right\rvert \le N \cdot \mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{RSPK\text{-}Bind}}(\mathcal{D}) + (N+1)(N+2) \cdot \mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{SPK\text{-}Bind}}(\mathcal{C})\).

<!-- PDF page 91 -->

At this point, the session key \(\mathsf{K}_{\mathsf{SESSION}}\) of the tested session \(\pi\) is uniformly random from the adversary's view. Moreover, there may be one accepted session using the same session key, but such a session must be the matching session of \(\pi\). All session keys held by other accepted sessions are independent of \(\mathsf{K}_{\mathsf{SESSION}}\). Therefore, \(\mathsf{Adv}^{G_{B5}}(\mathcal{A}) = 0\). It remains to bound \(\Pr[\mathsf{QUERY} : G_{B5}]\).

**Game \(G_{B6}\) (Randomized \(\mathsf{c}_{\mathsf{seed}}^B\)).** In this game, we modify the computation of \(\mathsf{c}_{\mathsf{seed}}^B = \mathsf{K}_{\mathsf{ENC}}^B \oplus \mathsf{seed}_B\) in \(\pi^{\mathsf{Resp}}\) by replacing it with \(\hat{\mathsf{c}}_{\mathsf{seed}}^B = \mathsf{K}_{\mathsf{ENC}}^B \oplus \widehat{\mathsf{seed}}_B\), where \(\widehat{\mathsf{seed}}_B \leftarrow_{\$} \{0,1\}^\lambda\) is sampled uniformly and independently of \(\mathsf{seed}_B\). Importantly, after Game \(G_{B5}\), the initiator session \(\pi^{\mathsf{Init}}\) accepts the session key only if \(\pi^{\mathsf{Resp}}\) is its matching session; otherwise, \(\pi^{\mathsf{Init}}\) aborts. Since \(\mathsf{K}_{\mathsf{ENC}}^B\) is uniformly random and independent of the adversary's view in Game \(G_{B5}\), the values \(\mathsf{K}_{\mathsf{ENC}}^B \oplus \mathsf{seed}_B\) and \(\mathsf{K}_{\mathsf{ENC}}^B \oplus \widehat{\mathsf{seed}}_B\) are identically distributed from the adversary's view. Hence, Games \(G_{B5}\) and \(G_{B6}\) are identical from the adversary's view. Therefore, \(\Pr[\mathsf{QUERY} : G_{B5}] = \Pr[\mathsf{QUERY} : G_{B6}]\).

**Game \(G_{B7}\) (Random \(\mathsf{K}_B^{\mathsf{Test}}\)).** In this game, we replace the KEM key \(\mathsf{K}_B^{\mathsf{Test}}\) in \(\pi\) and \(\pi'\) with a uniformly random key. By an argument analogous to that for Game \(G_{A7}\), using the party \(P^*\) guessed in Game \(G_{B3}\), we have

\[
\left\lvert \Pr[\mathsf{QUERY} : G_{B6}] - \Pr[\mathsf{QUERY} : G_{B7}] \right\rvert \le 2\,\mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{IND\text{-}ECPA}}(\mathcal{B}_2).
\]

**Analysis of \(\Pr[\mathsf{QUERY} : G_{B7}]\).** In this game, the key \(\mathsf{K}_B^{\mathsf{Test}}\) is uniformly random and independent of \(\mathsf{ct}\) and \(\mathsf{cpk}\) in sessions \(\pi\) and \(\pi'\). Therefore, we have

\[
\Pr[\mathsf{QUERY} : G_{B7}] \le \frac{q_{\mathsf{G}}}{\lvert \mathcal{K} \rvert}.
\]

Combining all the bounds derived above completes the proof of Case B. \(\square\)

**Lemma 11.4 (QROM counterpart of Lemma 11.2).** With the notation and assumptions of Theorem 9.3, and modeling PRF as a quantum-accessible random oracle \(\mathsf{G}\) to which the adversary makes at most \(q_{\mathsf{G}}\) quantum queries, there exist QPT adversaries \(\mathcal{B}_2\), \(\mathcal{C}\), \(\mathcal{D}\), and \(\mathcal{F}\), running in time comparable to that of \(\mathcal{A}\), such that

\[
\begin{aligned}
\mathsf{Adv}_{\mathsf{pMAKE}}^{\mathsf{FM}_3\text{-}\mathsf{KS}}(\mathcal{A}) &\le 4NS^2\delta + 4NS^3 \cdot \mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{Key\text{-}Coll}}(\mathcal{F}) \\
&\quad + 2NS^2 \left( 2\sqrt{(q_{\mathsf{G}}+1)\left( 2\,\mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{IND\text{-}ECPA}}(\mathcal{B}_2) + \frac{4q_{\mathsf{G}}}{\lvert \mathcal{K} \rvert} + \beta \right)} + \beta \right) .
\end{aligned}
\]

\[
\begin{aligned}
\mathsf{Adv}_{\mathsf{pMAKE}}^{\mathsf{FM}_4\text{-}\mathsf{KS}}(\mathcal{A}) &\le 4NS^2\delta + 4NS^3 \cdot \mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{Key\text{-}Coll}}(\mathcal{F}) \\
&\quad + 2NS^2 \left( 2\sqrt{(q_{\mathsf{G}}+1)\left( 2\,\mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{IND\text{-}ECPA}}(\mathcal{B}_2) + \frac{4q_{\mathsf{G}}}{\lvert \mathcal{K} \rvert} + \beta \right)} + \beta \right) .
\end{aligned}
\]

where \(\beta = N \cdot \mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{RSPK\text{-}Bind}}(\mathcal{D}) + (N+1)(N+2) \cdot \mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{SPK\text{-}Bind}}(\mathcal{C})\).

*Proof.* Similar to the ROM analysis, we consider \(\mathsf{Adv}_{\mathsf{pMAKE}}^{(\mathsf{FM}_3 \lor \mathsf{FM}_4)\text{-}\mathsf{KS}}(\mathcal{A})\) and assume that the tested session satisfies \(\mathsf{FM}_3 \lor \mathsf{FM}_4\); otherwise, the adversary trivially loses the game. In particular, it holds that \(\mathsf{Adv}_{\mathsf{pMAKE}}^{\mathsf{FM}_3\text{-}\mathsf{KS}}(\mathcal{A}) \le \mathsf{Adv}_{\mathsf{pMAKE}}^{(\mathsf{FM}_3 \lor \mathsf{FM}_4)\text{-}\mathsf{KS}}(\mathcal{A})\) and \(\mathsf{Adv}_{\mathsf{pMAKE}}^{\mathsf{FM}_4\text{-}\mathsf{KS}}(\mathcal{A}) \le \mathsf{Adv}_{\mathsf{pMAKE}}^{(\mathsf{FM}_3 \lor \mathsf{FM}_4)\text{-}\mathsf{KS}}(\mathcal{A})\). In the following, we mainly highlight the games where the analysis deviates from the ROM proof (Lemma 11.2).

**Game \(G_0\).** This game corresponds to the original game defining \(\mathsf{Adv}_{\mathsf{pMAKE}}^{(\mathsf{FM}_3 \lor \mathsf{FM}_4)\text{-}\mathsf{KS}}(\mathcal{A})\). Thus,

\[
\mathsf{Adv}_{\mathsf{pMAKE}}^{(\mathsf{FM}_3 \lor \mathsf{FM}_4)\text{-}\mathsf{KS}}(\mathcal{A}) = \mathsf{Adv}^{G_0}(\mathcal{A}).
\]

**Case Distinction.** Let \(\pi\) denote the tested session and let \(\pi'\) denote its (unique) PartialMatch session. We further write \(\pi^{\mathsf{Init}}\) and \(\pi^{\mathsf{Resp}}\) to denote the initiator and responder sessions among \(\{\pi, \pi'\}\), respectively. Next, we consider the following two cases in Game \(G_0\). Case A (denoted by \(G_A\)):

<!-- PDF page 92 -->

the adversary never issues \(\mathsf{RevealEph}(\pi^{\mathsf{Init}})\). Case B (denoted by \(G_B\)): the adversary never issues \(\mathsf{RevealEph}(\pi^{\mathsf{Resp}})\). Accordingly, we can bound the adversary's success probability by

\[
\mathsf{Adv}^{G_0}(\mathcal{A}) \le \mathsf{Adv}^{G_A}(\mathcal{A}) + \mathsf{Adv}^{G_B}(\mathcal{A}).
\]

## Case A: the adversary never issues \(\mathsf{RevealEph}(\pi^{\mathsf{Init}})\).

**Game \(G_{A1} - G_{A3}\).** The games \(G_{A1} - G_{A3}\) are the same as Games \(G_{A1} - G_{A3}\) in the proof of Lemma 11.2.

**Game \(G_{A4}\) (Random \(\mathsf{K}_{\mathsf{SESSION}}, \mathsf{K}_{\mathsf{ENC}}^A, \mathsf{K}_{\mathsf{ENC}}^B\)).** In this game, the random oracle \(\mathsf{G}\) accessed by \(\mathcal{A}\) is replaced by an oracle \(\mathsf{G}'\) defined as follows. Let \(\overline{\mathsf{G}}\) be an independently sampled random oracle, and let \(\mathsf{K}_A^{\mathsf{Test}}\) denote the \(\mathsf{K}_A\) value in the sessions \(\pi\) and \(\pi'\). For each \(\mathsf{K}_B \in \mathcal{K}\), we define \(\mathsf{G}'(\mathsf{K}_A^{\mathsf{Test}}, \mathsf{K}_B) = \overline{\mathsf{G}}(\mathsf{K}_A^{\mathsf{Test}}, \mathsf{K}_B)\) and set \(\mathsf{G}'(x) = \mathsf{G}(x)\) for all other inputs \(x\). Notably, the challenger still uses \(\mathsf{G}(\mathsf{K}_A^{\mathsf{Test}}, \cdot)\) in \(\pi\) and \(\pi'\) to compute \((\mathsf{K}_{\mathsf{SESSION}}, \mathsf{K}_{\mathsf{ENC}}^A, \mathsf{K}_{\mathsf{ENC}}^B)\).

Let \(z = (\mathsf{pk}^*, \mathsf{sk}^*, \mathsf{seed}^*, \mathsf{ct}^*, K^*)\) where \((\mathsf{pk}^*, \mathsf{sk}^*) \leftarrow_{\$} \mathsf{SKeyGen}(1^\lambda)\), \(\mathsf{seed}^* \leftarrow_{\$} \{0,1\}^\lambda\), \((\mathsf{pk}_e^*, \mathsf{sk}_e^*) \leftarrow \mathsf{EKeyGen}(\mathsf{pk}^*, \mathsf{seed}^*)\), \(\mathsf{cpk}^* \leftarrow \mathsf{CombPK}(\mathsf{pk}^*, \mathsf{pk}_e^*)\), and \((\mathsf{ct}^*, K^*) \leftarrow_{\$} \mathsf{Encaps}_{\mathsf{AFS}}(\mathsf{cpk}^*)\). Sample an independent random oracle \(\overline{\mathsf{G}}\), and define \(\mathsf{G}'\) as above. Define \(S^* = \{(K^*, \mathsf{K}_B) \mid \mathsf{K}_B \in \mathcal{K}\}\). For every \(x \in S^*\), define \(\mathsf{G}(x) = \overline{\mathsf{G}}(x)\) and set \(\mathsf{G}(x) = \mathsf{G}'(x)\) for all other inputs \(x \notin S^*\). Let \(A_{G_{A4}}^{\lvert O \rangle}(z)\) be an oracle algorithm that perfectly simulates the game \(G_{A4}\) for \(\mathcal{A}\), except that it first uses the random oracle \(O\) to simulate the random oracle accessed by \(\mathcal{A}\). Moreover, \(A\) uses \(\mathsf{pk}^*\) as the long-term public key of \(\pi_{\mathsf{Init}}\).actor, and embeds \(\mathsf{seed}_A = \mathsf{seed}^*\), \(\mathsf{ct}_A = \mathsf{ct}^*\), and \(\mathsf{K}_A = K^*\) into the sessions \(\pi^{\mathsf{Init}}\) and \(\pi^{\mathsf{Resp}}\), and finally returns 1 if \(\mathcal{A}\) wins the game. Thus, we have \(\mathsf{Adv}^{G_{A3}}(\mathcal{A}) = \Pr[A_{G_{A4}}^{\mathsf{G}}(z) \Rightarrow 1]\) and \(\mathsf{Adv}^{G_{A4}}(\mathcal{A}) = \Pr[A_{G_{A4}}^{\mathsf{G}'}(z) \Rightarrow 1]\).

Lemma 5.9 states that \(\left\lvert \Pr[A_{G_{A4}}^{\mathsf{G}}(z) \Rightarrow 1] - \Pr[A_{G_{A4}}^{\mathsf{G}'}(z) \Rightarrow 1] \right\rvert \le 2\sqrt{(q_G + 1)\Pr[\mathsf{FIND} : A_{G_{A4}}^{\mathsf{G}' \setminus S^*}(z)]}\). Here \(\Pr[\mathsf{FIND} : A_{G_{A4}}^{\mathsf{G}' \setminus S^*}(z)]\) denotes the probability that the oracle \(\mathcal{O}_{S^*}^{SC}\) ever outputs 1 during the execution of \(A_{G_{A4}}^{\mathsf{G}' \setminus S^*}(z)\). Therefore,

\[
\left\lvert \mathsf{Adv}^{G_{A3}}(\mathcal{A}) - \mathsf{Adv}^{G_{A4}}(\mathcal{A}) \right\rvert \le 2\sqrt{(q_G + 1)\Pr[\mathsf{FIND} : A_{G_{A4}}^{\mathsf{G}' \setminus S^*}(z)]}.
\]

**Game \(G_{A5}\) (Abort on BAD).** This game applies the same modification as in Game \(G_{A5}\) of Lemma 11.2. We define the event BAD as follows: BAD occurs if either (i) the responder session \(\pi^{\mathsf{Resp}}\) accepts but \((\pi^{\mathsf{Init}}.\mathsf{id}_A, \pi^{\mathsf{Init}}.\mathsf{c}_{\mathsf{seed}}^A) \ne (\pi^{\mathsf{Resp}}.\mathsf{id}_A, \pi^{\mathsf{Resp}}.\mathsf{c}_{\mathsf{seed}}^A)\), or (ii) the initiator session \(\pi^{\mathsf{Init}}\) accepts but \(\pi^{\mathsf{Resp}}\) is not the matching session of \(\pi^{\mathsf{Init}}\). If the event BAD occurs, the game aborts. At this point, the session key \(\mathsf{K}_{\mathsf{SESSION}}\) of the tested session \(\pi\) is uniformly random from the view of \(\mathcal{A}\), and we have

\[
\mathsf{Adv}^{G_{A5}}(\mathcal{A}) = 0.
\]

If the BAD event does not occur, games \(G_{A4}\) and \(G_{A5}\) are identical. Therefore, we have \(\left\lvert \mathsf{Adv}^{G_{A4}}(\mathcal{A}) - \mathsf{Adv}^{G_{A5}}(\mathcal{A}) \right\rvert \le \Pr[\mathsf{BAD} : G_{A4}]\). Similarly, we have \(\left\lvert \Pr[\mathsf{FIND} : A_{G_{A4}}^{G' \setminus S^*}(z)] - \Pr[\mathsf{FIND} : A_{G_{A5}}^{G' \setminus S^*}(z)] \right\rvert \le \Pr[\mathsf{BAD} : G_{A4}]\). By an argument analogous to that for Game \(G_{A5}\) in Lemma 11.2, we obtain \(\Pr[\mathsf{BAD} : G_{A4}] \le N \cdot \mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{RSPK\text{-}Bind}}(\mathcal{D}) + (N+1)(N+2) \cdot \mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{SPK\text{-}Bind}}(\mathcal{C})\). Therefore,

\[
\left\lvert \mathsf{Adv}^{G_{A4}}(\mathcal{A}) - \mathsf{Adv}^{G_{A5}}(\mathcal{A}) \right\rvert \le N \cdot \mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{RSPK\text{-}Bind}}(\mathcal{D}) + (N+1)(N+2) \cdot \mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{SPK\text{-}Bind}}(\mathcal{C}),
\]

\[
\left\lvert \Pr[\mathsf{FIND} : A_{G_{A4}}^{G' \setminus S^*}(z)] \le \Pr[\mathsf{FIND} : A_{G_{A5}}^{G' \setminus S^*}(z)] \right\rvert \le N \cdot \mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{RSPK\text{-}Bind}}(\mathcal{D}) + (N+1)(N+2) \cdot \mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{SPK\text{-}Bind}}(\mathcal{C}).
\]

**Game \(G_{A6}\) (Randomized \(c_{\mathsf{seed}}^A\)).** In this game, we modify the computation of \(c_{\mathsf{seed}}^A = \mathsf{K}_{\mathsf{ENC}}^A \oplus \mathsf{seed}_A\) in \(\pi^{\mathsf{Init}}\) by replacing it with \(\hat{c}_{\mathsf{seed}}^A = \mathsf{K}_{\mathsf{ENC}}^A \oplus \widehat{\mathsf{seed}}_A\), where \(\widehat{\mathsf{seed}}_A \leftarrow_{\$} \{0,1\}^\lambda\) is sampled uniformly and independently of \(\mathsf{seed}_A\). Importantly, after Game \(G_{A5}\), the responder session \(\pi^{\mathsf{Resp}}\) accepts the session key only if it receives the honest third message from \(\pi^{\mathsf{Init}}\), otherwise \(\pi^{\mathsf{Resp}}\) aborts. Since \(\mathsf{K}_{\mathsf{ENC}}^A\) is derived from the hidden value \(\mathsf{G}(\mathsf{K}_A^{\mathsf{Test}}, \mathsf{K}_B^{\mathsf{Test}})\), while \(\mathcal{A}\) only has access to \(\mathsf{G}' \setminus S^*\), the key \(\mathsf{K}_{\mathsf{ENC}}^A\) is uniformly random and independent of the adversary's view in the execution of \(A_{G_{A5}}^{\mathsf{G}' \setminus S^*}(z)\). Therefore, the values \(\mathsf{K}_{\mathsf{ENC}}^A \oplus \mathsf{seed}_A\) and \(\mathsf{K}_{\mathsf{ENC}}^A \oplus \widehat{\mathsf{seed}}_A\) are identically distributed from the adversary's view. Hence, the

<!-- PDF page 93 -->

executions \(A_{G_{A5}}^{\mathsf{G}' \setminus S^*}(z)\) and \(A_{G_{A6}}^{\mathsf{G}' \setminus S^*}(z)\) induce identical distributions on all variables relevant to the event FIND. Therefore,

\[
\Pr[\mathsf{FIND} : A_{G_{A5}}^{\mathsf{G}' \setminus S^*}(z)] = \Pr[\mathsf{FIND} : A_{G_{A6}}^{\mathsf{G}' \setminus S^*}(z)].
\]

**Game \(G'_{A6}\) (Random \(K^*\)).** It remains to bound \(\Pr[\mathsf{FIND} : A_{G_{A6}}^{G' \setminus S^*}(z)]\). In this game, we replace the \(K^*\) in \(z\) and \(S^*\) for \(A_{G_{A6}}^{G' \setminus S^*}(z)\) with a uniformly random \(\hat{\mathsf{K}}^*\). That is, let \(\hat{z} = (\mathsf{pk}^*, \mathsf{sk}^*, \mathsf{seed}^*, \mathsf{ct}^*, \hat{\mathsf{K}}^*)\) and \(\hat{S}^* = \{(\hat{\mathsf{K}}^*, \mathsf{K}_B) \mid \mathsf{K}_B \in \mathcal{K}\}\). To bound \(\left\lvert \Pr[\mathsf{FIND} : A_{G_{A6}}^{\mathsf{G}' \setminus S^*}(z)] - \Pr[\mathsf{FIND} : A_{G_{A6}}^{\mathsf{G}' \setminus \hat{S}^*}(\hat{z})] \right\rvert\), we construct an IND-ECPA adversary \(\mathcal{B}_2\) against AFS-KEM as follows. Specifically, \(\mathcal{B}_2\) receives \((\mathsf{pk}_s^*, \mathsf{pk}_e^*, \mathsf{cpk}^*, \mathsf{sk}_s^*, \mathsf{ct}^*, \mathsf{K}_b^*)\) from its challenger. Adversary \(\mathcal{B}_2\) honestly simulates the view of \(\mathcal{A}\) as \(A_{G_{A6}}^{\mathsf{G}' \setminus S^*}(z)\), except that it sets \(\mathsf{pk}_s^*\) as the public key of \(P^*\) and embeds \(\mathsf{cpk}_A = \mathsf{cpk}^*\) and \(\mathsf{ct}_A = \mathsf{ct}^*\) into sessions \(\pi\) and \(\pi'\), respectively. Moreover, \(\mathcal{B}_2\) uses \(\mathsf{K}_b^*\) as the KEM key \(\mathsf{K}_A\) in both \(\pi\) and \(\pi'\), samples a quantum random oracle \(\mathsf{G}'\), and uses the oracle \(\mathsf{G}' \setminus S_b^*\) to answer adversary (quantum) RO queries, where \(S_b^* = \{(\mathsf{K}_b^*, \mathsf{K}_B) \mid \mathsf{K}_B \in \mathcal{K}\}\). If the FIND event occurs, \(\mathcal{B}_2\) returns 1. When \(b = 0\), we have \(\Pr[\mathcal{B}_2 \Rightarrow 1 : b = 0] = \Pr[\mathsf{FIND} : A_{G_{A6}}^{G' \setminus S^*}(z)]\). When \(b = 1\), we have \(\Pr[\mathcal{B}_2 \Rightarrow 1 : b = 1] = \Pr[\mathsf{FIND} : A_{G_{A6}}^{G' \setminus \hat{S}^*}(\hat{z})]\). Therefore,

\[
\left\lvert \Pr[\mathsf{FIND} : A_{G_{A6}}^{\mathsf{G}' \setminus S^*}(z)] - \Pr[\mathsf{FIND} : A_{G_{A6}}^{\mathsf{G}' \setminus \hat{S}^*}(\hat{z})] \right\rvert \le 2\,\mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{IND\text{-}ECPA}}(\mathcal{B}_2).
\]

**Analysis of \(\Pr[\mathsf{FIND} : A_{G_{A6}}^{\mathsf{G}' \setminus \hat{S}^*}(\hat{z})]\).** Recall that \(\hat{z} = (\mathsf{pk}^*, \mathsf{sk}^*, \mathsf{seed}^*, \mathsf{ct}^*, \hat{\mathsf{K}}^*)\), and that \(A_{G_{A6}}^{\mathsf{G}' \setminus \hat{S}^*}(\hat{z})\) still uses the value \(\mathsf{G}(\hat{\mathsf{K}}^*, \cdot)\) to derive \(\mathsf{K}_{\mathsf{SESSION}}, \mathsf{K}_{\mathsf{ENC}}^A, \mathsf{K}_{\mathsf{ENC}}^B\) for the sessions \(\pi\) and \(\pi'\), while the adversary \(\mathcal{A}\) does not access \(\mathsf{G}\). Therefore, we define an algorithm \(\hat{A}_{G_{A6}}^{\mathsf{G}' \setminus \hat{S}^*}(\mathsf{pk}^*, \mathsf{sk}^*, \mathsf{seed}^*, \mathsf{ct}^*)\) that is identical to \(A_{G_{A6}}^{\mathsf{G}' \setminus \hat{S}^*}(\hat{z})\), except that it samples \(\mathsf{K}_{\mathsf{SESSION}}, \mathsf{K}_{\mathsf{ENC}}^A, \mathsf{K}_{\mathsf{ENC}}^B\) uniformly at random for \(\pi\) and \(\pi'\) (instead of computing them via \(\mathsf{G}(\hat{\mathsf{K}}^*, \cdot)\)). It is immediate that we have \(\hat{A}_{G_{A6}}^{\mathsf{G}' \setminus \hat{S}^*}(\mathsf{pk}^*, \mathsf{sk}^*, \mathsf{seed}^*)\) and \(A_{G_{A6}}^{\mathsf{G}' \setminus \hat{S}^*}(\hat{z})\) induce identical views for \(\mathcal{A}\). Hence, \(\Pr[\mathsf{FIND} : A_{G_{A6}}^{\mathsf{G}' \setminus \hat{S}^*}(\hat{z})] = \Pr[\mathsf{FIND} : \hat{A}_{G_{A6}}^{\mathsf{G}' \setminus \hat{S}^*}(\mathsf{pk}^*, \mathsf{sk}^*, \mathsf{seed}^*, \mathsf{ct}^*)]\). Note that the test key \(\hat{S}^*\) is independent of \(\mathsf{pk}^*, \mathsf{sk}^*, \mathsf{seed}^*\), and is uniformly random from the adversary's view. By Lemma 5.10, it follows that

\[
\Pr[\mathsf{FIND} : \hat{A}_{G_{A6}}^{\mathsf{G}' \setminus \hat{S}^*}(\mathsf{pk}^*, \mathsf{sk}^*, \mathsf{seed}^*, \mathsf{ct}^*)] \le \frac{4q_{\mathsf{G}}}{\lvert \mathcal{K} \rvert}.
\]

Combining all the bounds derived above completes the proof of Case A.

**Case B: the adversary never issues \(\mathsf{RevealEph}(\pi^{\mathsf{Resp}})\).** In Case B, we can obtain the same bound as in Case A. The analysis of Case B closely follows that of Case A. For completeness, we provide a proof sketch that highlights the only points where the two cases differ.

**Game \(G_{B1} - G_{B3}\).** The games \(G_{B1} - G_{B3}\) are identical to the corresponding games \(G_{B1} - G_{B3}\) in the ROM analysis (Lemma 11.2) of Case B.

**Game \(G_{B4}\) (Random \(\mathsf{K}_{\mathsf{SESSION}}, \mathsf{K}_{\mathsf{ENC}}^A, \mathsf{K}_{\mathsf{ENC}}^B\)).** This game applies a similar modification as in Game \(G_{A4}\), except that we replace \(\mathsf{K}_A^{\mathsf{Test}}\) with \(\mathsf{K}_B^{\mathsf{Test}}\). More specifically, let \(\mathsf{K}_B^{\mathsf{Test}}\) denote the encapsulated key \(\mathsf{K}_B\) in sessions \(\pi\) and \(\pi'\). We define a modified random oracle \(\mathsf{G}'\) as follows. Let \(\overline{\mathsf{G}}\) be an independently sampled random oracle. For every \(\mathsf{K}_A \in \mathcal{K}\), define \(\mathsf{G}'(\mathsf{K}_A, \mathsf{K}_B^{\mathsf{Test}}) = \overline{\mathsf{G}}(\mathsf{K}_A, \mathsf{K}_B^{\mathsf{Test}})\), and set \(\mathsf{G}'(x) = \mathsf{G}(x)\) for all other inputs \(x\). Notably, the challenger still uses \(\mathsf{G}(\cdot, \mathsf{K}_B^{\mathsf{Test}})\) in sessions \(\pi\) and \(\pi'\) to compute \((\mathsf{K}_{\mathsf{SESSION}}, \mathsf{K}_{\mathsf{ENC}}^A, \mathsf{K}_{\mathsf{ENC}}^B)\).

Let \(z = (\mathsf{pk}^*, \mathsf{sk}^*, \mathsf{seed}^*, \mathsf{ct}^*, K^*)\) be defined analogously as in Game \(G_{A4}\). Define \(S^* = \{(\mathsf{K}_A, K^*) \mid \mathsf{K}_A \in \mathcal{K}\}\). For every \(x \in S^*\), define \(\mathsf{G}(x) = \overline{\mathsf{G}}(x)\) and set \(\mathsf{G}(x) = \mathsf{G}'(x)\) for all other inputs \(x \notin S^*\). Let \(A_{G_{B4}}^{\lvert O \rangle}(z)\) be an oracle algorithm that perfectly simulates the game \(G_{B4}\) for \(\mathcal{A}\), except that it first uses the random oracle \(O\) to simulate the random oracle accessed by \(\mathcal{A}\). Moreover, \(A\) uses \(\mathsf{pk}^*\) as the long-term public key of \(\pi_{\mathsf{Resp}}\).actor, and embeds \(\mathsf{seed}_B = \mathsf{seed}^*\), \(\mathsf{ct}_B = \mathsf{ct}^*\), and \(\mathsf{K}_B = K^*\) into the sessions \(\pi^{\mathsf{Init}}\) and \(\pi^{\mathsf{Resp}}\), and finally returns 1 if \(\mathcal{A}\) wins the game. Thus, we have \(\mathsf{Adv}^{G_{B3}}(\mathcal{A}) = \Pr[A_{G_{B4}}^{\mathsf{G}}(z) \Rightarrow 1]\) and \(\mathsf{Adv}^{G_{B4}}(\mathcal{A}) = \Pr[A_{G_{B4}}^{\mathsf{G}'}(z) \Rightarrow 1]\). Using Lemma 5.9 with the same argument as in Case A, we have

\[
\left\lvert \mathsf{Adv}^{G_{B3}}(\mathcal{A}) - \mathsf{Adv}^{G_{B4}}(\mathcal{A}) \right\rvert \le 2\sqrt{(q_{\mathsf{G}} + 1)\Pr[\mathsf{FIND} : A_{G_{B4}}^{\mathsf{G}' \setminus S^*}(z)]}.
\]

<!-- PDF page 94 -->

**Game \(G_{B5}\) (Abort on BAD).** This game applies the same modification as in Game \(G_{A5}\). We define the event BAD as follows: BAD occurs if either (i) the responder session \(\pi^{\mathsf{Resp}}\) accepts but \((\pi^{\mathsf{Init}}.\mathsf{id}_A, \pi^{\mathsf{Init}}.\mathsf{c}_{\mathsf{seed}}^A) \ne (\pi^{\mathsf{Resp}}.\mathsf{id}_A, \pi^{\mathsf{Resp}}.\mathsf{c}_{\mathsf{seed}}^A)\), or (ii) the initiator session \(\pi^{\mathsf{Init}}\) accepts but \(\pi^{\mathsf{Resp}}\) is not the matching session of \(\pi^{\mathsf{Init}}\). If the event BAD occurs, the game aborts. At this point, the session key \(\mathsf{K}_{\mathsf{SESSION}}\) of the tested session \(\pi\) is uniformly random from the view of \(\mathcal{A}\), and we have

\[
\mathsf{Adv}^{G_{B5}}(\mathcal{A}) = 0.
\]

Moreover, by an argument analogous to that for Game \(G_{A5}\), we obtain

\[
\left\lvert \mathsf{Adv}^{G_{B4}}(\mathcal{A}) - \mathsf{Adv}^{G_{B5}}(\mathcal{A}) \right\rvert \le N \cdot \mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{RSPK\text{-}Bind}}(\mathcal{D}) + 3N(N+1) \cdot \mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{SPK\text{-}Bind}}(\mathcal{C}),
\]

\[
\left\lvert \Pr[\mathsf{FIND} : A_{G_{B4}}^{\mathsf{G}' \setminus S^*}(z)] - \Pr[\mathsf{FIND} : A_{G_{B5}}^{\mathsf{G}' \setminus S^*}(z)] \right\rvert \le N \cdot \mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{RSPK\text{-}Bind}}(\mathcal{D}) + 3N(N+1) \cdot \mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{SPK\text{-}Bind}}(\mathcal{C}).
\]

**Game \(G_{B6}\) (Randomized \(c_{\mathsf{seed}}^B\)).** In this game, we modify the computation of \(c_{\mathsf{seed}}^B = \mathsf{K}_{\mathsf{ENC}}^B \oplus \mathsf{seed}_B\) in \(\pi^{\mathsf{Resp}}\) by replacing it with \(\hat{c}_{\mathsf{seed}}^B = \mathsf{K}_{\mathsf{ENC}}^B \oplus \widehat{\mathsf{seed}}_B\), where \(\widehat{\mathsf{seed}}_B \leftarrow_{\$} \{0,1\}^\lambda\) is sampled uniformly and independently of \(\mathsf{seed}_B\). Importantly, after Game \(G_{B5}\), the initiator session \(\pi^{\mathsf{Init}}\) accepts the session key if and only if it is the matching session of \(\pi^{\mathsf{Resp}}\); otherwise, \(\pi^{\mathsf{Init}}\) aborts. In particular, \(\pi^{\mathsf{Init}}\) does not need to recover the seed from the received value \(c_{\mathsf{seed}}^B\) in any execution relevant to the event FIND. Since \(\mathsf{K}_{\mathsf{ENC}}^B\) is derived from the hidden value \(\mathsf{G}(\mathsf{K}_A^{\mathsf{Test}}, \mathsf{K}_B^{\mathsf{Test}})\), while \(\mathcal{A}\) only has access to \(\mathsf{G}' \setminus S^*\), the key \(\mathsf{K}_{\mathsf{ENC}}^B\) is uniformly random and independent of the adversary's view in the execution of \(A_{G_{B5}}^{\mathsf{G}' \setminus S^*}(z)\). Therefore, the values \(\mathsf{K}_{\mathsf{ENC}}^B \oplus \mathsf{seed}_B\) and \(\mathsf{K}_{\mathsf{ENC}}^B \oplus \widehat{\mathsf{seed}}_B\) are identically distributed from the adversary's view. Hence, the executions \(A_{G_{B5}}^{\mathsf{G}' \setminus S^*}(z)\) and \(A_{G_{B6}}^{\mathsf{G}' \setminus S^*}(z)\) induce identical distributions on all variables relevant to the event FIND. Therefore,

\[
\Pr[\mathsf{FIND} : A_{G_{B5}}^{\mathsf{G}' \setminus S^*}(z)] = \Pr[\mathsf{FIND} : A_{G_{B6}}^{\mathsf{G}' \setminus S^*}(z)].
\]

**Game \(G'_{B6}\) (Random \(K^*\)).** In this game, we replace the \(K^*\) in \(z\) and \(S^*\) for \(A_{G_{B6}}^{G' \setminus S^*}(z)\) with a uniformly random \(\hat{\mathsf{K}}^*\). That is, let \(\hat{z} = (\mathsf{pk}^*, \mathsf{sk}^*, \mathsf{seed}^*, \mathsf{ct}^*, \hat{\mathsf{K}}^*)\) and \(\hat{S}^* = \{(\mathsf{K}_A, \hat{\mathsf{K}}^*) \mid \mathsf{K}_A \in \mathcal{K}\}\). To bound \(\left\lvert \Pr[\mathsf{FIND} : A_{G_{B6}}^{G' \setminus S^*}(z)] - \Pr[\mathsf{FIND} : A_{G_{B6}}^{G' \setminus \hat{S}^*}(\hat{z})] \right\rvert\), we construct an IND-ECPA adversary \(\mathcal{B}_2\) against AFS-KEM as follows. Specifically, \(\mathcal{B}_2\) receives \((\mathsf{pk}_s^*, \mathsf{pk}_e^*, \mathsf{cpk}^*, \mathsf{sk}_s^*, \mathsf{ct}^*, \mathsf{K}_b^*)\) from its challenger. Adversary \(\mathcal{B}_2\) honestly simulates the view of \(\mathcal{A}\) as \(A_{G_{B6}}^{\mathsf{G}' \setminus S^*}(z)\), except that it sets \(\mathsf{pk}_s^*\) as the public key of \(P^*\) and embeds \(\mathsf{cpk}_B = \mathsf{cpk}^*\) and \(\mathsf{ct}_B = \mathsf{ct}^*\) into sessions \(\pi\) and \(\pi'\), respectively. Moreover, \(\mathcal{B}_2\) uses \(\mathsf{K}_b^*\) as the KEM key \(\mathsf{K}_B\) in both \(\pi\) and \(\pi'\), samples a quantum random oracle \(\mathsf{G}'\), and uses the oracle \(\mathsf{G}' \setminus S_b^*\) to answer adversary (quantum) RO queries, where \(S_b^* = \{(\mathsf{K}_A, \mathsf{K}_b^*) \mid \mathsf{K}_A \in \mathcal{K}\}\). If the FIND event occurs, \(\mathcal{B}_2\) returns 1. When \(b = 0\), we have \(\Pr[\mathcal{B}_2 \Rightarrow 1 : b = 0] = \Pr[\mathsf{FIND} : A_{G_{B6}}^{G' \setminus S^*}(z)]\). When \(b = 1\), we have \(\Pr[\mathcal{B}_2 \Rightarrow 1 : b = 1] = \Pr[\mathsf{FIND} : A_{G_{B6}}^{G' \setminus \hat{S}^*}(\hat{z})]\). Therefore,

\[
\left\lvert \Pr[\mathsf{FIND} : A_{G_{B6}}^{\mathsf{G}' \setminus S^*}(z)] - \Pr[\mathsf{FIND} : A_{G_{B6}}^{\mathsf{G}' \setminus \hat{S}^*}(\hat{z})] \right\rvert \le 2\,\mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{IND\text{-}ECPA}}(\mathcal{B}_2).
\]

**Analysis of \(\Pr[\mathsf{FIND} : A_{G_{B6}}^{\mathsf{G}' \setminus \hat{S}^*}(\hat{z})]\).** Since \(\hat{\mathsf{K}}^*\) is uniformly random from the adversary's view, Lemma 5.10 implies that

\[
\Pr[\mathsf{FIND} : A_{G_{B6}}^{\mathsf{G}' \setminus \hat{S}^*}(\hat{z})] \le \frac{4q_{\mathsf{G}}}{\lvert \mathcal{K} \rvert}.
\]

Combining all the bounds above completes the proof of Case B. \(\square\)

### 11.3 Explicit Authentication Analysis for pMAKE

**Theorem 11.5.** Let there be at most \(N\) parties and at most \(S\) sessions activated in the Init-EA and Resp-EA games. Suppose that the underlying AFS-KEM is \(\delta\)-correct, \(\gamma\)-spreadness, and satisfies perfect ExtractPK-correctness and ephemeral-key-generation equivalence. Then, for any polynomial-time adversary \(\mathcal{A}\) attacking the Init-EA or Resp-EA security of pMAKE, there exist polynomial-time

<!-- PDF page 95 -->

adversaries \(\mathcal{B}\), \(\mathcal{C}\), \(\mathcal{D}\), \(\mathcal{F}\), and \(\mathcal{Z}\), constructed below and running in time comparable to that of \(\mathcal{A}\), such that

\[
\begin{aligned}
\mathsf{Adv}_{\mathsf{pMAKE}}^{\mathsf{Init\text{-}EA}}(\mathcal{A}) &\le \frac{N^2}{2^{k_1}} + \frac{S^2}{2^{k_2}} + \frac{S^2}{2^{\gamma}} + 2NS^2\delta \\
&\quad + NS \left( \begin{array}{l} 2\mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{IND\text{-}LCK\text{-}SCCA}}(\mathcal{B}) + \mathsf{Adv}_{\mathsf{PRF}}^{\mathsf{dual\text{-}PRF}}(\mathcal{Z}) + 4S \cdot \mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{Key\text{-}Coll}}(\mathcal{F}) \\ + (N+1)(N+2)S \cdot \mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{SPK\text{-}Bind}}(\mathcal{C}) + 3\mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{RSPK\text{-}Bind}}(\mathcal{D}) \end{array} \right) .
\end{aligned}
\]

\[
\begin{aligned}
\mathsf{Adv}_{\mathsf{pMAKE}}^{\mathsf{Resp\text{-}EA}}(\mathcal{A}) &\le \frac{N^2}{2^{k_1}} + \frac{S^2}{2^{k_2}} + \frac{S^2}{2^{\gamma}} + 2NS^2\delta \\
&\quad + NS \left( \begin{array}{l} 2\mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{IND\text{-}LCK\text{-}SCCA}}(\mathcal{B}) + \mathsf{Adv}_{\mathsf{PRF}}^{\mathsf{dual\text{-}PRF}}(\mathcal{Z}) + 4S \cdot \mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{Key\text{-}Coll}}(\mathcal{F}) \\ + (N+1)(N+2)S \cdot \mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{SPK\text{-}Bind}}(\mathcal{C}) + 3\mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{RSPK\text{-}Bind}}(\mathcal{D}) \end{array} \right) .
\end{aligned}
\]

*Proof.* We give a unified analysis for Init-EA and Resp-EA. We begin by defining game \(G_0\), which is identical to the Init-EA game except for the win condition. Specifically, the adversary is said to win the experiment if the session \(\pi\) output by the adversary satisfies \(\mathsf{MalAcc}_{\mathsf{Init}}(\pi) = \mathsf{true}\) or \(\mathsf{MalAcc}_{\mathsf{Resp}}(\pi) = \mathsf{true}\). It is immediate that \(\mathsf{Adv}_{\mathsf{pMAKE}}^{\mathsf{Init\text{-}EA}}(\mathcal{A}) \le \mathsf{Adv}^{G_0}(\mathcal{A})\) and \(\mathsf{Adv}_{\mathsf{pMAKE}}^{\mathsf{Resp\text{-}EA}}(\mathcal{A}) \le \mathsf{Adv}^{G_0}(\mathcal{A})\). Therefore, it suffices to bound \(\mathsf{Adv}^{G_0}(\mathcal{A})\).

We first assume that all honest users possess distinct long-term public keys, and that all honest sessions compute distinct combined public keys \(\mathsf{cpk}\), including \(\mathsf{cpk}_A\) for initiator sessions and \(\mathsf{cpk}_B\) for responder sessions. Moreover, we assume that every honest responder session that receives an honestly generated \(\mathsf{cpk}_A\) from an honest initiator session computes a distinct ciphertext \(\mathsf{ct}_A\). Similarly, every honest initiator session that receives an honestly generated \(\mathsf{cpk}_B\) from an honest responder session computes a distinct ciphertext \(\mathsf{ct}_B\).

Since long-term public keys have min-entropy at least \(k_1\), combined public keys generated honestly from a fixed long-term public key have min-entropy at least \(k_2\), and the ciphertexts of AFS-KEM satisfy \(\gamma\)-spreadness, these assumptions contribute \(\frac{N^2}{2^{k_1}} + \frac{S^2}{2^{k_2}} + \frac{S^2}{2^{\gamma}}\) to the final bound. Under these assumptions, it is impossible for any session to have more than one PartialMatch session or more than one Match session.

This proof largely mirrors the analysis for the cases \(\mathsf{FM}_5 \lor \mathsf{FM}_6\) in Lemma 11.3, except for the treatment of Game \(G_7\). In the following analysis, we assume that the session \(\pi\) output by the adversary satisfies \(\mathsf{MalAccInit}(\pi) = \mathsf{true}\) or \(\mathsf{MalAccResp}(\pi) = \mathsf{true}\), otherwise the adversary trivially loses the game.

**Game \(G_1\) (Abort if Collision in \(\mathsf{K}_A\) or \(\mathsf{K}_B\)).** Let \(\pi\) denote the session output by the adversary in the game. Let \(\pi'\) denote the unique session, if it exists, such that \((\pi'.\mathsf{cpk}_A, \pi'.\mathsf{ct}_A) = (\pi.\mathsf{cpk}_A, \pi.\mathsf{ct}_A)\) when \(\pi\).role = Resp, and such that \((\pi'.\mathsf{cpk}_B, \pi'.\mathsf{ct}_B) = (\pi.\mathsf{cpk}_B, \pi.\mathsf{ct}_B)\) when \(\pi\).role = Init.

In this game, we define the COLL event as follows. The event COLL occurs if \(\pi'\) exists and \((\pi'.\mathsf{cpk}_B, \pi'.\mathsf{ct}_B) \ne (\pi.\mathsf{cpk}_B, \pi.\mathsf{ct}_B)\) (resp. \((\pi'.\mathsf{cpk}_A, \pi'.\mathsf{ct}_A) \ne (\pi.\mathsf{cpk}_A, \pi.\mathsf{ct}_A)\)), but \(\pi.\mathsf{K}_B = \pi'.\mathsf{K}_B\) (resp. \(\pi.\mathsf{K}_A = \pi'.\mathsf{K}_A\)), when \(\pi\).role = Resp (resp. \(\pi\).role = Init). If the COLL event occurs, we abort the game. Since Games \(G_0\) and \(G_1\) are identical unless COLL occurs, we have \(\left\lvert \mathsf{Adv}^{G_0}(\mathcal{A}) - \mathsf{Adv}^{G_1}(\mathcal{A}) \right\rvert \le \Pr[\mathsf{COLL} : G_0]\). Using the same argument as in Game \(G_1\) of Lemma 11.3, we obtain

\[
\left\lvert \mathsf{Adv}^{G_0}(\mathcal{A}) - \mathsf{Adv}^{G_1}(\mathcal{A}) \right\rvert \le 4NS^2 \cdot \mathsf{Adv}_{\mathsf{AFS\text{-}KEM}}^{\mathsf{Key\text{-}Coll}}(\mathcal{F}).
\]

**Game \(G_2\) (KEM Correctness).** In this game, we define the event \(\mathsf{ERR}_1\) to occur if the decapsulation of \(\mathsf{ct}_A\) (resp. \(\mathsf{ct}_B\)) in \(\pi'\) (if it exists) does not equal the corresponding encapsulated key when \(\pi\).role = Resp (resp. \(\pi\).role = Init). Moreover, if \(\pi'\) is further a PartialMatch session of \(\pi\), we define the event \(\mathsf{ERR}_2\) to occur if the decapsulation of \(\mathsf{ct}_B\) (resp. \(\mathsf{ct}_A\)) in \(\pi'\) does not equal the corresponding encapsulated key when \(\pi\).role = Resp (resp. \(\pi\).role = Init). If \(\mathsf{ERR}_1\) or \(\mathsf{ERR}_2\) occurs, we abort the game. Using the same argument for \(\delta\)-correctness property for AFS-KEM as in Game \(G_2\) of Lemma 11.3, we obtain

\[
\left\lvert \mathsf{Adv}^{G_1}(\mathcal{A}) - \mathsf{Adv}^{G_2}(\mathcal{A}) \right\rvert \le 2NS^2\delta.
\]

**Game \(G_3\) (Guessing \(\pi\).peer and \(\pi\)).** In this game, we guess the session \(\pi\) output by the adversary and its peer identity \(\pi\).peer, and abort if either guess is incorrect. Formally, we sample \(P^*\) uniformly

<!-- PDF page 96 -->

from the \(N\) parties and sample one session instance \(\pi^*\) uniformly over the at most \(S\) sessions. If \(P^* \neq \pi.\mathsf{peer}\) or \(\pi^* \neq \pi\), where \(\pi\) is the session output by the adversary, the game is aborted. Since the probability of guessing correctly is \(1/(NS)\), we have

\[
\mathsf{Adv}^{G_2}(\mathcal{A}) \le NS \cdot \mathsf{Adv}^{G_3}(\mathcal{A}).
\]

**Game \(G_4\) (New win condition).** In this game, we modify the win condition as follows. The adversary \(\mathcal{A}\) wins if and only if the guessed session \(\pi\) accepts and satisfies \(\mathsf{MalAcc}_{\mathsf{Init}}(\pi) = \mathsf{true}\) or \(\mathsf{MalAcc}_{\mathsf{Resp}}(\pi) = \mathsf{true}\). The game is stopped at the moment when \(\pi\) accepts. Notably, the party \(P^*\) remains uncorrupted in \(G_4\). It is evident that any adversary that wins Game \(G_3\) also wins Game \(G_4\). Thus,

\[
\mathsf{Adv}^{G_3}(\mathcal{A}) \le \mathsf{Adv}^{G_4}(\mathcal{A}).
\]

**Game \(G_5\) (Random \(\mathsf{K}_A\) or \(\mathsf{K}_B\)).** In this game, we replace the KEM key \(\mathsf{K}_A\) (resp. \(\mathsf{K}_B\)) in the tested session \(\pi\) with an independently uniform key \(\tilde{k} \xleftarrow{\$} \mathcal{K}\) if \(\pi.\mathsf{role} = \mathsf{Resp}\) (resp. \(\pi.\mathsf{role} = \mathsf{Init}\)). Let \(\pi'\) denote the unique session, if it exists, such that \((\pi'.\mathsf{cpk}_A, \pi'.\mathsf{ct}_A) = (\pi.\mathsf{cpk}_A, \pi.\mathsf{ct}_A)\) when \(\pi.\mathsf{role} = \mathsf{Resp}\), and such that \((\pi'.\mathsf{cpk}_B, \pi'.\mathsf{ct}_B) = (\pi.\mathsf{cpk}_B, \pi.\mathsf{ct}_B)\) when \(\pi.\mathsf{role} = \mathsf{Init}\). If such a session \(\pi'\) exists, we replace the corresponding KEM key in \(\pi'\) with the same key \(\tilde{k}\). Using the same argument as in Game \(G_5\) of Lemma 11.3, we obtain

\[
\left\lvert \mathsf{Adv}^{G_4}(\mathcal{A}) - \mathsf{Adv}^{G_5}(\mathcal{A}) \right\rvert \le 2\, \mathsf{Adv}^{\mathsf{IND\text{-}LCK\text{-}SCCA}}_{\mathsf{AFS\text{-}KEM}}(\mathcal{B}).
\]

**Game \(G_6\) (Random \(\mathsf{K}_{\mathsf{SESSION}}\), \(\mathsf{K}^A_{\mathsf{ENC}}\), \(\mathsf{K}^B_{\mathsf{ENC}}\)).** In this game, we replace the keys \(\mathsf{K}_{\mathsf{SESSION}}\), \(\mathsf{K}^A_{\mathsf{ENC}}\), and \(\mathsf{K}^B_{\mathsf{ENC}}\) in the session \(\pi\) with independently sampled uniform keys \(\hat{\mathsf{K}}_{\mathsf{SESSION}}\), \(\hat{\mathsf{K}}^A_{\mathsf{ENC}}\), and \(\hat{\mathsf{K}}^B_{\mathsf{ENC}}\), respectively. If \(\pi'\) exists and is the \(\mathsf{PartialMatch}\) session of \(\pi\), we use the same uniform keys \(\hat{\mathsf{K}}_{\mathsf{SESSION}}\), \(\hat{\mathsf{K}}^A_{\mathsf{ENC}}\), and \(\hat{\mathsf{K}}^B_{\mathsf{ENC}}\) in \(\pi'\). Otherwise, if \(\pi'\) exists but is not a \(\mathsf{PartialMatch}\) session of \(\pi\), we use independently sampled uniform keys \(\overline{\mathsf{K}}_{\mathsf{SESSION}}\), \(\overline{\mathsf{K}}^A_{\mathsf{ENC}}\), and \(\overline{\mathsf{K}}^B_{\mathsf{ENC}}\) in \(\pi'\). Notably, after Game \(G_1\), if \(\pi'\) exists but is not a \(\mathsf{PartialMatch}\) session of \(\pi\), then we must have \((\pi'.\mathsf{cpk}_B, \pi'.\mathsf{ct}_B) \neq (\pi.\mathsf{cpk}_B, \pi.\mathsf{ct}_B)\) (resp. \((\pi'.\mathsf{cpk}_A, \pi'.\mathsf{ct}_A) \neq (\pi.\mathsf{cpk}_A, \pi.\mathsf{ct}_A)\)), and \(\pi.\mathsf{K}_B \neq \pi'.\mathsf{K}_B\) (resp. \(\pi.\mathsf{K}_A \neq \pi'.\mathsf{K}_A\)) when \(\pi.\mathsf{role} = \mathsf{Resp}\) (resp. \(\pi.\mathsf{role} = \mathsf{Init}\)).

Using the same argument as in Game \(G_6\) of Lemma 11.3, we can construct an adversary \(\mathcal{Z}\) against the \(\mathsf{dual\text{-}PRF}\) security of the PRF such that

\[
\left\lvert \mathsf{Adv}^{G_5}(\mathcal{A}) - \mathsf{Adv}^{G_6}(\mathcal{A}) \right\rvert \le \mathsf{Adv}^{\mathsf{dual\text{-}PRF}}_{\mathsf{PRF}}(\mathcal{Z}).
\]

**Game \(G_7\) (Abort on \(\mathsf{BAD}\)).** In this game, we define the \(\mathsf{BAD}\) event as follows: \(\mathsf{BAD}\) occurs if the guessed session \(\pi\) satisfies \(\mathsf{MalAcc}_{\mathsf{Init}}(\pi) = \mathsf{true}\) or \(\mathsf{MalAcc}_{\mathsf{Resp}}(\pi) = \mathsf{true}\). If \(\mathsf{BAD}\) occurs, we abort the game. Since every winning execution is aborted in Game \(G_7\), we have

\[
\mathsf{Adv}^{G_7}(\mathcal{A}) = 0.
\]

It follows that \(\left\lvert \mathsf{Adv}^{G_6}(\mathcal{A}) - \mathsf{Adv}^{G_7}(\mathcal{A}) \right\rvert \le \Pr[\mathsf{BAD} : G_6]\). We now analyze \(\Pr[\mathsf{BAD} : G_6]\). In Game \(G_6\), the keys \(\hat{\mathsf{K}}^A_{\mathsf{ENC}}\) and \(\hat{\mathsf{K}}^B_{\mathsf{ENC}}\) of the session \(\pi\) are uniform from the adversary's view. Moreover, if the \(\mathsf{PartialMatch}\) session \(\pi^{\mathsf{PartialMatch}}\) of \(\pi\) exists, then it uses the same keys \(\hat{\mathsf{K}}^A_{\mathsf{ENC}}\) and \(\hat{\mathsf{K}}^B_{\mathsf{ENC}}\). We consider the following cases.

**Case 1:** The \(\mathsf{PartialMatch}\) session \(\pi^{\mathsf{PartialMatch}}\) of \(\pi\) does not exist. Here, the keys \(\hat{\mathsf{K}}^A_{\mathsf{ENC}}\) and \(\hat{\mathsf{K}}^B_{\mathsf{ENC}}\) of the tested session \(\pi\) are uniform from the adversary's view and are never used in any other session. Therefore, \(\mathsf{seed}'_A = \hat{\mathsf{K}}^A_{\mathsf{ENC}} \oplus \mathsf{c}^A_{\mathsf{seed}}\) (resp. \(\mathsf{seed}'_B = \hat{\mathsf{K}}^B_{\mathsf{ENC}} \oplus \mathsf{c}^B_{\mathsf{seed}}\)) computed in \(\pi\) is uniform from the adversary's view when \(\pi.\mathsf{role} = \mathsf{Resp}\) (resp. \(\pi.\mathsf{role} = \mathsf{Init}\)). Using the same argument as in Game \(G_7\) of Lemma 11.3, we can construct an adversary \(\mathcal{D}\) against the \(\mathsf{RSPK\text{-}Bind}\) security of \(\mathsf{AFS\text{-}KEM}\) such that \(\Pr[\mathsf{BAD} : \text{Case 1}] \le 2\, \mathsf{Adv}^{\mathsf{RSPK\text{-}Bind}}_{\mathsf{AFS\text{-}KEM}}(\mathcal{D})\).

**Case 2:** The unique \(\mathsf{PartialMatch}\) session \(\pi^{\mathsf{PartialMatch}}\) of \(\pi\) exists and \(\pi.\mathsf{role} = \mathsf{Resp}\). In this case, \(\mathsf{BAD}\) implies that the adversary has tampered with the third protocol message. That is, \((\mathsf{id}_A, \mathsf{c}^A_{\mathsf{seed}})\) sent by the \(\mathsf{PartialMatch}\) session differs from \((P^*, \mathsf{c}'^A_{\mathsf{seed}})\) received by \(\pi\).

<!-- PDF page 97 -->

- **Case 2.a:** If \(\mathsf{id}_A \neq P^*\), we construct an adversary \(\mathcal{C}\) against the \(\mathsf{SPK\text{-}Bind}\) security of AFS-KEM. Adversary \(\mathcal{C}\) receives the challenge tuple \((\mathsf{cpk}^*, \mathsf{seed}^*_e, \mathsf{pk}^*_s, \mathsf{sk}^*_s, \overline{\mathsf{pk}}^*_s, \overline{\mathsf{sk}}^*_s)\) and perfectly simulates Game \(G_6\) for \(\mathcal{A}\), except that it first guesses the \(\mathsf{PartialMatch}\) session \(\pi^{\mathsf{PartialMatch}}\) of \(\pi\) uniformly over the \(S\) sessions, and guesses the identity \(\mathsf{id}_A\) uniformly over the \(N\) parties. Thus, \(\mathcal{C}\) guesses correctly with probability at least \(1/(NS)\). Then \(\mathcal{C}\) sets \(\mathsf{pk}_{\mathsf{id}_A} = \mathsf{pk}^*_s\) and \(\mathsf{pk}_{P^*} = \overline{\mathsf{pk}}^*_s\). Moreover, \(\mathcal{C}\) embeds \(\mathsf{seed}_A = \mathsf{seed}^*_e\) and \(\mathsf{cpk}_A = \mathsf{cpk}^*\) into the session \(\pi^{\mathsf{PartialMatch}}\). When \(\pi\) receives \((P^*, \mathsf{ct}_B, \mathsf{c}'^A_{\mathsf{seed}})\), \(\mathcal{C}\) honestly decrypts \(\mathsf{c}'^A_{\mathsf{seed}}\) and outputs the corresponding \(\mathsf{seed}'_A\) to its challenger. Let \((\mathsf{pk}^{A'}_e, \mathsf{sk}^{A'}_e) \leftarrow \mathsf{EKeyGen}_c(\mathsf{cpk}^*, \mathsf{seed}'_A)\) and \(\mathsf{pk}'_A \leftarrow \mathsf{ExtractPK}(\mathsf{cpk}^*, \mathsf{pk}^{A'}_e)\). Since \(\mathsf{CA}_{\mathsf{Verf}}(P^*, \mathsf{pk}'_A) = 1\) and \(\mathsf{pk}_{P^*} = \overline{\mathsf{pk}}^*_s\), we have \(\mathsf{pk}'_A = \overline{\mathsf{pk}}^*_s\). Therefore, if the \(\mathsf{BAD}\) event occurs in this case and \(\mathcal{C}\) guesses correctly, then \(\mathcal{C}\) wins its static public-key binding game. Hence, \(\Pr[\mathsf{BAD} : \text{Case 2.a}] \le NS \cdot \mathsf{Adv}^{\mathsf{SPK\text{-}Bind}}_{\mathsf{AFS\text{-}KEM}}(\mathcal{C})\).
- **Case 2.b:** If \(\mathsf{id}_A = P^*\) but \(\mathsf{c}^A_{\mathsf{seed}} \neq \mathsf{c}'^A_{\mathsf{seed}}\), we again construct an adversary \(\mathcal{C}\) against the \(\mathsf{SPK\text{-}Bind}\) security of AFS-KEM. Adversary \(\mathcal{C}\) receives the challenge tuple \((\mathsf{cpk}^*, \mathsf{seed}^*_e, \mathsf{pk}^*_s, \mathsf{sk}^*_s, \overline{\mathsf{pk}}^*_s, \overline{\mathsf{sk}}^*_s)\) and perfectly simulates Game \(G_6\) for \(\mathcal{A}\), except that it first guesses \(\pi^{\mathsf{PartialMatch}}\) uniformly over the \(S\) sessions, with success probability at least \(1/S\). \(\mathcal{C}\) then sets \(\mathsf{pk}_{\mathsf{id}_A} = \mathsf{pk}^*_s\) and embeds \(\mathsf{seed}_A = \mathsf{seed}^*_e\) and \(\mathsf{cpk}_A = \mathsf{cpk}^*\) into \(\pi^{\mathsf{PartialMatch}}\). When \(\pi\) receives \((\mathsf{id}_A, \mathsf{ct}_B, \mathsf{c}'^A_{\mathsf{seed}})\), \(\mathcal{C}\) honestly decrypts \(\mathsf{c}'^A_{\mathsf{seed}}\) and outputs the corresponding \(\mathsf{seed}'_A\) to its challenger. Let \((\mathsf{pk}^{A'}_e, \mathsf{sk}^{A'}_e) \leftarrow \mathsf{EKeyGen}_c(\mathsf{cpk}^*, \mathsf{seed}'_A)\) and \(\mathsf{pk}'_A \leftarrow \mathsf{ExtractPK}(\mathsf{cpk}^*, \mathsf{pk}^{A'}_e)\). Since \(\mathsf{CA}_{\mathsf{Verf}}(\mathsf{id}_A, \mathsf{pk}'_A) = 1\) and \(\mathsf{pk}_{\mathsf{id}_A} = \mathsf{pk}^*_s\), we have \(\mathsf{pk}'_A = \mathsf{pk}^*_s\). Moreover, since \(\mathsf{c}^A_{\mathsf{seed}} \neq \mathsf{c}'^A_{\mathsf{seed}}\) and the OTP key used to recover the seed is the same, we have \(\mathsf{seed}'_A \neq \mathsf{seed}^*_e\). Therefore, if the \(\mathsf{BAD}\) event occurs in this case and \(\mathcal{C}\) guesses correctly, then \(\mathcal{C}\) wins the static public-key binding game. Hence, \(\Pr[\mathsf{BAD} : \text{Case 2.b}] \le S \cdot \mathsf{Adv}^{\mathsf{SPK\text{-}Bind}}_{\mathsf{AFS\text{-}KEM}}(\mathcal{C})\).

**Case 3:** The unique \(\mathsf{PartialMatch}\) session \(\pi^{\mathsf{PartialMatch}}\) of \(\pi\) exists and \(\pi.\mathsf{role} = \mathsf{Init}\). If the \(\mathsf{PartialMatch}\) session aborts, then \(\hat{\mathsf{K}}^B_{\mathsf{ENC}}\) is never used in any other session. Therefore, the value \(\mathsf{seed}'_B = \hat{\mathsf{K}}^B_{\mathsf{ENC}} \oplus \mathsf{c}^B_{\mathsf{seed}}\) computed in \(\pi\) is uniform from the adversary's view. Similarly to the analysis in Case 1, this case can be bounded by \(\mathsf{Adv}^{\mathsf{RSPK\text{-}Bind}}_{\mathsf{AFS\text{-}KEM}}(\mathcal{D})\).

It remains to consider the case where \(\pi^{\mathsf{PartialMatch}}\) accepts. In this case, \(\mathsf{BAD}\) implies that the adversary has tampered with either the third or the fourth protocol message between \(\pi\) and \(\pi^{\mathsf{PartialMatch}}\). Specifically, the tuple \((\mathsf{id}_A, \mathsf{c}^A_{\mathsf{seed}}, \mathsf{id}_B = P^*, \mathsf{c}^B_{\mathsf{seed}})\) maintained by \(\pi\) differs from \((\mathsf{id}'_A, \mathsf{c}'^A_{\mathsf{seed}}, \mathsf{id}'_B, \mathsf{c}'^B_{\mathsf{seed}})\) maintained by \(\pi^{\mathsf{PartialMatch}}\). We consider the following subcases.

- **Case 3.a:** If \(\mathsf{id}_A \neq \mathsf{id}'_A\), this analysis is similar to Case 2.a. We construct an adversary \(\mathcal{C}\) against the \(\mathsf{SPK\text{-}Bind}\) security of AFS-KEM. Adversary \(\mathcal{C}\) receives the challenge tuple \((\mathsf{cpk}^*, \mathsf{seed}^*_e, \mathsf{pk}^*_s, \mathsf{sk}^*_s, \overline{\mathsf{pk}}^*_s, \overline{\mathsf{sk}}^*_s)\) and perfectly simulates Game \(G_6\) for \(\mathcal{A}\), except that it first guesses the session \(\pi^{\mathsf{PartialMatch}}\) uniformly over the \(S\) sessions, and guesses the identities \(\mathsf{id}_A\) and \(\mathsf{id}'_A\) uniformly over the \(N\) parties. Notably, \(\mathcal{C}\) guesses correctly with probability at least \(1/(N^2S)\). Then \(\mathcal{C}\) sets \(\mathsf{pk}_{\mathsf{id}_A} = \mathsf{pk}^*_s\) and \(\mathsf{pk}_{\mathsf{id}'_A} = \overline{\mathsf{pk}}^*_s\). Moreover, \(\mathcal{C}\) embeds \(\mathsf{seed}_A = \mathsf{seed}^*_e\) and \(\mathsf{cpk}_A = \mathsf{cpk}^*\) into the session \(\pi\). When \(\pi^{\mathsf{PartialMatch}}\) receives \((\mathsf{id}'_A, \mathsf{ct}_B, \mathsf{c}'^A_{\mathsf{seed}})\), \(\mathcal{C}\) honestly decrypts \(\mathsf{c}'^A_{\mathsf{seed}}\) and outputs the corresponding \(\mathsf{seed}'_A\) to its challenger. Similarly to Case 2.a, if the \(\mathsf{BAD}\) event occurs in this case and \(\mathcal{C}\) guesses correctly, then \(\mathcal{C}\) wins its static public-key binding game. Hence, \(\Pr[\mathsf{BAD} : \text{Case 3.a}] \le N^2S \cdot \mathsf{Adv}^{\mathsf{SPK\text{-}Bind}}_{\mathsf{AFS\text{-}KEM}}(\mathcal{C})\).
- **Case 3.b:** If \(\mathsf{id}_B \neq \mathsf{id}'_B\), this analysis is similar to Case 2.a. We also construct an adversary \(\mathcal{C}\) against the \(\mathsf{SPK\text{-}Bind}\) security of AFS-KEM. Since \(\mathsf{id}_B = P^*\) has already been guessed in \(G_3\), \(\mathcal{C}\) only needs to guess \(\pi^{\mathsf{PartialMatch}}\) and \(\mathsf{id}'_B\), with success probability at least \(1/(NS)\). Thus, \(\Pr[\mathsf{BAD} : \text{Case 3.b}] \le NS \cdot \mathsf{Adv}^{\mathsf{SPK\text{-}Bind}}_{\mathsf{AFS\text{-}KEM}}(\mathcal{C})\).
- **Case 3.c:** If \(\mathsf{id}_A = \mathsf{id}'_A\) and \(\mathsf{c}^A_{\mathsf{seed}} \neq \mathsf{c}'^A_{\mathsf{seed}}\), this analysis is similar to Case 2.b. We also construct an adversary \(\mathcal{C}\) against the \(\mathsf{SPK\text{-}Bind}\) security of AFS-KEM as follows. Adversary \(\mathcal{C}\) receives the challenge tuple \((\mathsf{cpk}^*, \mathsf{seed}^*_e, \mathsf{pk}^*_s, \mathsf{sk}^*_s, \overline{\mathsf{pk}}^*_s, \overline{\mathsf{sk}}^*_s)\) and perfectly simulates Game \(G_6\) for \(\mathcal{A}\), except that it first guesses \(\pi^{\mathsf{PartialMatch}}\) uniformly over the \(S\) sessions and guesses \(\mathsf{id}_A\) uniformly over the \(N\) parties, with success probability at least \(1/(NS)\). \(\mathcal{C}\) then sets \(\mathsf{pk}_{\mathsf{id}_A} = \mathsf{pk}^*_s\) and embeds \(\mathsf{seed}_A = \mathsf{seed}^*_e\) and \(\mathsf{cpk}_A = \mathsf{cpk}^*\) into \(\pi\). When \(\pi^{\mathsf{PartialMatch}}\) receives \((\mathsf{id}_A, \mathsf{ct}_B, \mathsf{c}'^A_{\mathsf{seed}})\), \(\mathcal{C}\) honestly decrypts \(\mathsf{c}'^A_{\mathsf{seed}}\) and outputs the corresponding \(\mathsf{seed}'_A\) to its challenger. Let \((\mathsf{pk}^{A'}_e, \mathsf{sk}^{A'}_e) \leftarrow \mathsf{EKeyGen}_c(\mathsf{cpk}^*, \mathsf{seed}'_A)\) and \(\mathsf{pk}'_A \leftarrow \mathsf{ExtractPK}(\mathsf{cpk}^*, \mathsf{pk}^{A'}_e)\). Since \(\mathsf{CA}_{\mathsf{Verf}}(\mathsf{id}_A, \mathsf{pk}'_A) = 1\) and \(\mathsf{pk}_{\mathsf{id}_A} = \mathsf{pk}^*_s\), we have \(\mathsf{pk}'_A = \mathsf{pk}^*_s\). Moreover, since \(\mathsf{c}^A_{\mathsf{seed}} \neq \mathsf{c}'^A_{\mathsf{seed}}\) and the OTP key used to recover the seed is the same, we have

<!-- PDF page 98 -->

\(\mathsf{seed}'_A \neq \mathsf{seed}^*_e\). Therefore, if the \(\mathsf{BAD}\) event occurs in this case and \(\mathcal{C}\) guesses correctly, then \(\mathcal{C}\) wins the static public-key binding game. Hence, \(\Pr[\mathsf{BAD} : \text{Case 3.c}] \le NS \cdot \mathsf{Adv}^{\mathsf{SPK\text{-}Bind}}_{\mathsf{AFS\text{-}KEM}}(\mathcal{C})\).

- **Case 3.d:** If \(\mathsf{id}_B = \mathsf{id}'_B\) and \(\mathsf{c}^B_{\mathsf{seed}} \neq \mathsf{c}'^B_{\mathsf{seed}}\), the analysis is analogous to Case 3.c. Since \(\mathsf{id}_B = P^*\) has already been guessed, \(\mathcal{C}\) only needs to guess \(\pi^{\mathsf{PartialMatch}}\), with success probability at least \(1/S\). Thus, \(\Pr[\mathsf{BAD} : \text{Case 3.d}] \le S \cdot \mathsf{Adv}^{\mathsf{SPK\text{-}Bind}}_{\mathsf{AFS\text{-}KEM}}(\mathcal{C})\).

For simplicity, we reuse the notation \(\mathcal{C}\) for the \(\mathsf{SPK\text{-}Bind}\) reductions in the above cases. Combining the above cases, we obtain

\[
\left\lvert \mathsf{Adv}^{G_6}(\mathcal{A}) - \mathsf{Adv}^{G_7}(\mathcal{A}) \right\rvert \le 3\, \mathsf{Adv}^{\mathsf{RSPK\text{-}Bind}}_{\mathsf{AFS\text{-}KEM}}(\mathcal{D}) + (N+1)(N+2)S \cdot \mathsf{Adv}^{\mathsf{SPK\text{-}Bind}}_{\mathsf{AFS\text{-}KEM}}(\mathcal{C}).
\]

Combining all the bounds derived above completes the proof. \(\square\)

## References

ADPS16. Erdem Alkim, Léo Ducas, Thomas Pöppelmann, and Peter Schwabe. Post-quantum key exchange - A new hope. In Thorsten Holz and Stefan Savage, editors, *USENIX Security 2016: 25th USENIX Security Symposium*, pages 327–343, Austin, TX, USA, August 10–12, 2016. USENIX Association. URL: `https://www.usenix.org/conference/usenixsecurity16/technical-sessions/presentation/alkim`.

AHU19. Andris Ambainis, Mike Hamburg, and Dominique Unruh. Quantum security proofs using semi-classical oracles. In Alexandra Boldyreva and Daniele Micciancio, editors, *Advances in Cryptology – CRYPTO 2019, Part II*, volume 11693 of *Lecture Notes in Computer Science*, pages 269–295, Santa Barbara, CA, USA, August 18–22, 2019. Springer, Cham, Switzerland. `https://doi.org/10.1007/978-3-030-26951-7_10`.

Alb17. Martin R. Albrecht. On dual lattice attacks against small-secret LWE and parameter choices in HElib and SEAL. In Jean-Sébastien Coron and Jesper Buus Nielsen, editors, *Advances in Cryptology – EUROCRYPT 2017, Part II*, volume 10211 of *Lecture Notes in Computer Science*, pages 103–129, Paris, France, April 30 – May 4, 2017. Springer, Cham, Switzerland. `https://doi.org/10.1007/978-3-319-56614-6_4`.

AWK<sup>+</sup>25. Samy Amer, Yingchen Wang, Hunter Kippen, Thinh Dang, Daniel Genkin, Andrew Kwong, Alexander Nelson, and Arkady Yerukhimovich. PQ-hammer: End-to-end key recovery attacks on post-quantum cryptography using rowhammer. In Marina Blanton, William Enck, and Cristina Nita-Rotaru, editors, *2025 IEEE Symposium on Security and Privacy*, pages 3567–3582, San Francisco, CA, USA, May 12–15, 2025. IEEE Computer Society Press. `https://doi.org/10.1109/SP61157.2025.00048`.

BBBV97. Charles H. Bennett, Ethan Bernstein, Gilles Brassard, and Umesh Vazirani. Strengths and weaknesses of quantum computing. *SIAM Journal on Computing*, 26(5):1510–1523, 1997. `https://doi.org/10.1137/S0097539796300933`.

BCCT12. Nir Bitansky, Ran Canetti, Alessandro Chiesa, and Eran Tromer. From extractable collision resistance to succinct non-interactive arguments of knowledge, and back again. In Shafi Goldwasser, editor, *ITCS 2012: 3rd Innovations in Theoretical Computer Science*, pages 326–349, Cambridge, MA, USA, January 8–10, 2012. Association for Computing Machinery. `https://doi.org/10.1145/2090236.2090263`.

BCD<sup>+</sup>16. Joppe W. Bos, Craig Costello, Léo Ducas, Ilya Mironov, Michael Naehrig, Valeria Nikolaenko, Ananth Raghunathan, and Douglas Stebila. Frodo: Take off the ring! Practical, quantum-secure key exchange from LWE. In Edgar R. Weippl, Stefan Katzenbeisser, Christopher Kruegel, Andrew C. Myers, and Shai Halevi, editors, *ACM CCS 2016: 23rd Conference on Computer and Communications Security*, pages 1006–1018, Vienna, Austria, October 24–28, 2016. ACM Press. `https://doi.org/10.1145/2976749.2978425`.

BCD<sup>+</sup>24. Manuel Barbosa, Deirdre Connolly, João Diogo Duarte, Aaron Kaiser, Peter Schwabe, Karoline Varner, and Bas Westerbaan. X-Wing. *IACR Communications in Cryptology (CiC)*, 1(1):21, 2024. `https://doi.org/10.62056/a3qj89n4e`.

BCGP08. Colin Boyd, Yvonne Cliff, Juan González Nieto, and Kenneth G. Paterson. Efficient one-round key exchange in the standard model. In Yi Mu, Willy Susilo, and Jennifer Seberry, editors, *ACISP 08: 13th Australasian Conference on Information Security and Privacy*, volume 5107 of *Lecture Notes in Computer Science*, pages 69–83, Wollongong, Australia, July 7–9, 2008. Springer Berlin Heidelberg, Germany. `https://doi.org/10.1007/978-3-540-70500-0_6`.

<!-- PDF page 99 -->

BCL<sup>+</sup>26. Hugo Beguinet, Céline Chevalier, Guirec Lebrun, Thomas Legavre, Thomas Ricosset, Maxime Roméas, and Éric Sageloli. DAKE: Bandwidth-efficient (u)AKE from double-KEM. In Shi Bai and Edoardo Persichetti, editors, *Public-Key Cryptography – PKC 2026*, volume 16554 of *Lecture Notes in Computer Science*. Springer, Cham, 2026. `https://doi.org/10.1007/978-3-032-26740-5\_1`.

BDF<sup>+</sup>11. Dan Boneh, Özgür Dagdelen, Marc Fischlin, Anja Lehmann, Christian Schaffner, and Mark Zhandry. Random oracles in a quantum world. In Dong Hoon Lee and Xiaoyun Wang, editors, *Advances in Cryptology – ASIACRYPT 2011*, volume 7073 of *Lecture Notes in Computer Science*, pages 41–69, Seoul, South Korea, December 4–8, 2011. Springer Berlin Heidelberg, Germany. `https://doi.org/10.1007/978-3-642-25385-0_3`.

BDK<sup>+</sup>18. Joppe W. Bos, Léo Ducas, Eike Kiltz, Tancrède Lepoint, Vadim Lyubashevsky, John M. Schanck, Peter Schwabe, Gregor Seiler, and Damien Stehlé. CRYSTALS - kyber: A cca-secure module-lattice-based KEM. In *2018 IEEE European Symposium on Security and Privacy, EuroS&P 2018, London, United Kingdom, April 24-26, 2018*, pages 353–367. IEEE, 2018. `https://doi.org/10.1109/EUROSP.2018.00032`.

Bel06. Mihir Bellare. New proofs for NMAC and HMAC: Security without collision-resistance. In Cynthia Dwork, editor, *Advances in Cryptology – CRYPTO 2006*, volume 4117 of *Lecture Notes in Computer Science*, pages 602–619, Santa Barbara, CA, USA, August 20–24, 2006. Springer Berlin Heidelberg, Germany. `https://doi.org/10.1007/11818175_36`.

BHH<sup>+</sup>19. Nina Bindel, Mike Hamburg, Kathrin Hövelmanns, Andreas Hülsing, and Edoardo Persichetti. Tighter proofs of CCA security in the quantum random oracle model. In Dennis Hofheinz and Alon Rosen, editors, *TCC 2019: 17th Theory of Cryptography Conference, Part II*, volume 11892 of *Lecture Notes in Computer Science*, pages 61–90, Nuremberg, Germany, December 1–5, 2019. Springer, Cham, Switzerland. `https://doi.org/10.1007/978-3-030-36033-7_3`.

BMS19. Colin Boyd, Anish Mathuria, and Douglas Stebila. *Protocols for Authentication and Key Establishment*. Information Security and Cryptography. Springer, Berlin, Heidelberg, 2 edition, 2019. `https://doi.org/10.1007/978-3-662-58146-9`.

BR93. Mihir Bellare and Phillip Rogaway. Random oracles are practical: A paradigm for designing efficient protocols. In Dorothy E. Denning, Raymond Pyle, Ravi Ganesan, Ravi S. Sandhu, and Victoria Ashby, editors, *ACM CCS 93: 1st Conference on Computer and Communications Security*, pages 62–73, Fairfax, Virginia, USA, November 3–5, 1993. ACM Press. `https://doi.org/10.1145/168588.168596`.

BR94. Mihir Bellare and Phillip Rogaway. Entity authentication and key distribution. In Douglas R. Stinson, editor, *Advances in Cryptology – CRYPTO’93*, volume 773 of *Lecture Notes in Computer Science*, pages 232–249, Santa Barbara, CA, USA, August 22–26, 1994. Springer Berlin Heidelberg, Germany. `https://doi.org/10.1007/3-540-48329-2_21`.

BRS02. John Black, Phillip Rogaway, and Thomas Shrimpton. Encryption-scheme security in the presence of key-dependent messages. In Kaisa Nyberg and Howard M. Heys, editors, *Selected Areas in Cryptography, 9th Annual International Workshop, SAC 2002, St. John’s, Newfoundland, Canada, August 15-16, 2002. Revised Papers*, volume 2595 of *Lecture Notes in Computer Science*, pages 62–75. Springer, 2002. `https://doi.org/10.1007/3-540-36492-7\_6`.

BS20. Nina Bindel and John M. Schanck. Decryption failure is more likely after success. In Jintai Ding and Jean-Pierre Tillich, editors, *Post-Quantum Cryptography - 11th International Conference, PQCrypto 2020*, pages 206–225, Paris, France, April 15–17, 2020. Springer, Cham, Switzerland. `https://doi.org/10.1007/978-3-030-44223-1_12`.

CDM24. Cas Cremers, Alexander Dax, and Niklas Medinger. Keeping up with the KEMs: Stronger security notions for KEMs and automated analysis of KEM-based protocols. In Bo Luo, Xiaojing Liao, Jun Xu, Engin Kirda, and David Lie, editors, *ACM CCS 2024: 31st Conference on Computer and Communications Security*, pages 1046–1060, Salt Lake City, UT, USA, October 14–18, 2024. ACM Press. `https://doi.org/10.1145/3658644.3670283`.

CF12. Cas J. F. Cremers and Michele Feltz. Beyond eCK: Perfect forward secrecy under actor compromise and ephemeral-key reveal. In Sara Foresti, Moti Yung, and Fabio Martinelli, editors, *ESORICS 2012: 17th European Symposium on Research in Computer Security*, volume 7459 of *Lecture Notes in Computer Science*, pages 734–751, Pisa, Italy, September 10–12, 2012. Springer Berlin Heidelberg, Germany. `https://doi.org/10.1007/978-3-642-33167-1_42`.

CH98. David Carrel and Dan Harkins. The Internet Key Exchange (IKE). RFC 2409, November 1998. `https://doi.org/10.17487/RFC2409`.

CK01. Ran Canetti and Hugo Krawczyk. Analysis of key-exchange protocols and their use for building secure channels. In Birgit Pfitzmann, editor, *Advances in Cryptology – EUROCRYPT 2001*, volume 2045 of *Lecture Notes in Computer Science*, pages 453–474, Innsbruck, Austria, May 6–10, 2001. Springer Berlin Heidelberg, Germany. `https://doi.org/10.1007/3-540-44987-6_28`.

<!-- PDF page 100 -->

CK02. Ran Canetti and Hugo Krawczyk. Security analysis of IKE’s signature-based key-exchange protocol. In Moti Yung, editor, *Advances in Cryptology – CRYPTO 2002*, volume 2442 of *Lecture Notes in Computer Science*, pages 143–161, Santa Barbara, CA, USA, August 18–22, 2002. Springer Berlin Heidelberg, Germany. URL: `https://eprint.iacr.org/2002/120/`, `https://doi.org/10.1007/3-540-45708-9_10`.

CMST25. Kévin Carrier, Charles Meyer-Hilfiger, Yixin Shen, and Jean-Pierre Tillich. Assessing the impact of a variant of MATZOV’s dual attack on kyber. In Yael Tauman Kalai and Seny F. Kamara, editors, *Advances in Cryptology – CRYPTO 2025, Part I*, volume 16000 of *Lecture Notes in Computer Science*, pages 444–476, Santa Barbara, CA, USA, August 17–21, 2025. Springer, Cham, Switzerland. `https://doi.org/10.1007/978-3-032-01855-7_15`.

CN11. Yuanmi Chen and Phong Q. Nguyen. BKZ 2.0: Better lattice security estimates. In Dong Hoon Lee and Xiaoyun Wang, editors, *Advances in Cryptology – ASIACRYPT 2011*, volume 7073 of *Lecture Notes in Computer Science*, pages 1–20, Seoul, South Korea, December 4–8, 2011. Springer Berlin Heidelberg, Germany. `https://doi.org/10.1007/978-3-642-25385-0_1`.

DB22. Jan-Pieter D’Anvers and Senne Batsleer. Multitarget decryption failure attacks and their application to Saber and Kyber. In Goichiro Hanaoka, Junji Shikata, and Yohei Watanabe, editors, *PKC 2022: 25th International Conference on Theory and Practice of Public Key Cryptography, Part I*, volume 13177 of *Lecture Notes in Computer Science*, pages 3–33, Virtual Event, March 8–11, 2022. Springer, Cham, Switzerland. `https://doi.org/10.1007/978-3-030-97121-2_1`.

DDGR20. Dana Dachman-Soled, Léo Ducas, Huijing Gong, and Mélissa Rossi. LWE with side information: Attacks and concrete security estimation. In Daniele Micciancio and Thomas Ristenpart, editors, *Advances in Cryptology – CRYPTO 2020, Part II*, volume 12171 of *Lecture Notes in Computer Science*, pages 329–358, Santa Barbara, CA, USA, August 17–21, 2020. Springer, Cham, Switzerland. `https://doi.org/10.1007/978-3-030-56880-1_12`.

DFM20. Jelle Don, Serge Fehr, and Christian Majenz. The measure-and-reprogram technique 2.0: Multi-round fiat-shamir and more. In Daniele Micciancio and Thomas Ristenpart, editors, *Advances in Cryptology – CRYPTO 2020, Part III*, volume 12172 of *Lecture Notes in Computer Science*, pages 602–631, Santa Barbara, CA, USA, August 17–21, 2020. Springer, Cham, Switzerland. `https://doi.org/10.1007/978-3-030-56877-1_21`.

DFMS19. Jelle Don, Serge Fehr, Christian Majenz, and Christian Schaffner. Security of the Fiat-Shamir transformation in the quantum random-oracle model. In Alexandra Boldyreva and Daniele Micciancio, editors, *Advances in Cryptology – CRYPTO 2019, Part II*, volume 11693 of *Lecture Notes in Computer Science*, pages 356–383, Santa Barbara, CA, USA, August 18–22, 2019. Springer, Cham, Switzerland. `https://doi.org/10.1007/978-3-030-26951-7_13`.

DGJ<sup>+</sup>19. Jan-Pieter D’Anvers, Qian Guo, Thomas Johansson, Alexander Nilsson, Frederik Vercauteren, and Ingrid Verbauwhede. Decryption failure attacks on IND-CCA secure lattice-based schemes. In Dongdai Lin and Kazue Sako, editors, *PKC 2019: 22nd International Conference on Theory and Practice of Public Key Cryptography, Part II*, volume 11443 of *Lecture Notes in Computer Science*, pages 565–598, Beijing, China, April 14–17, 2019. Springer, Cham, Switzerland. `https://doi.org/10.1007/978-3-030-17259-6_19`.

DH76. W. Diffie and M. Hellman. New directions in cryptography. *IEEE Transactions on Information Theory*, 22(6):644–654, 1976. `https://doi.org/10.1109/TIT.1976.1055638`.

DHK<sup>+</sup>21. Julien Duman, Kathrin Hövelmanns, Eike Kiltz, Vadim Lyubashevsky, and Gregor Seiler. Faster lattice-based KEMs via a generic Fujisaki-Okamoto transform using prefix hashing. In Giovanni Vigna and Elaine Shi, editors, *ACM CCS 2021: 28th Conference on Computer and Communications Security*, pages 2722–2737, Virtual Event, Republic of Korea, November 15–19, 2021. ACM Press. `https://doi.org/10.1145/3460120.3484819`.

DJK<sup>+</sup>25. Yevgeniy Dodis, Daniel Jost, Shuichi Katsumata, Thomas Prest, and Rolfe Schmidt. Triple ratchet: A bandwidth efficient hybrid-secure signal protocol. In Serge Fehr and Pierre-Alain Fouque, editors, *Advances in Cryptology – EUROCRYPT 2025, Part VIII*, volume 15608 of *Lecture Notes in Computer Science*, pages 302–331, Madrid, Spain, May 4–8, 2025. Springer, Cham, Switzerland. `https://doi.org/10.1007/978-3-031-91101-9_11`.

DRV20. Jan-Pieter D’Anvers, Mélissa Rossi, and Fernando Virdia. (One) failure is not an option: Bootstrapping the search for failures in lattice-based encryption schemes. In Anne Canteaut and Yuval Ishai, editors, *Advances in Cryptology – EUROCRYPT 2020, Part III*, volume 12107 of *Lecture Notes in Computer Science*, pages 3–33, Zagreb, Croatia, May 10–14, 2020. Springer, Cham, Switzerland. `https://doi.org/10.1007/978-3-030-45727-3_1`.

FO99. Eiichiro Fujisaki and Tatsuaki Okamoto. Secure integration of asymmetric and symmetric encryption schemes. In Michael J. Wiener, editor, *Advances in Cryptology – CRYPTO’99*, volume 1666 of *Lecture Notes in Computer Science*, pages 537–554, Santa Barbara, CA, USA, August 15–19, 1999. Springer Berlin Heidelberg, Germany. `https://doi.org/10.1007/3-540-48405-1_34`.

<!-- PDF page 101 -->

FO13. Eiichiro Fujisaki and Tatsuaki Okamoto. Secure integration of asymmetric and symmetric encryption schemes. *Journal of Cryptology*, 26(1):80–101, January 2013. `https://doi.org/10.1007/s00145-011-9114-1`.

FSXY12. Atsushi Fujioka, Koutarou Suzuki, Keita Xagawa, and Kazuki Yoneyama. Strongly secure authenticated key exchange from factoring, codes, and lattices. In Marc Fischlin, Johannes Buchmann, and Mark Manulis, editors, *PKC 2012: 15th International Conference on Theory and Practice of Public Key Cryptography*, volume 7293 of *Lecture Notes in Computer Science*, pages 467–484, Darmstadt, Germany, May 21–23, 2012. Springer Berlin Heidelberg, Germany. `https://doi.org/10.1007/978-3-642-30057-8_28`.

FSXY13. Atsushi Fujioka, Koutarou Suzuki, Keita Xagawa, and Kazuki Yoneyama. Practical and post-quantum authenticated key exchange from one-way secure key encapsulation mechanism. In Kefei Chen, Qi Xie, Weidong Qiu, Ninghui Li, and Wen-Guey Tzeng, editors, *ASIACCS 13: 8th ACM Symposium on Information, Computer and Communications Security*, pages 83–94, Hangzhou, China, May 8–10, 2013. ACM Press. `https://doi.org/10.1145/2484313.2484323`.

GHHM21. Alex B. Grilo, Kathrin Hövelmanns, Andreas Hülsing, and Christian Majenz. Tight adaptive reprogramming in the QROM. In Mehdi Tibouchi and Huaxiong Wang, editors, *Advances in Cryptology – ASIACRYPT 2021, Part I*, volume 13090 of *Lecture Notes in Computer Science*, pages 637–667, Singapore, December 6–10, 2021. Springer, Cham, Switzerland. `https://doi.org/10.1007/978-3-030-92062-3_22`.

GMR89. Shafi Goldwasser, Silvio Micali, and Charles Rackoff. The knowledge complexity of interactive proof systems. *SIAM J. Comput.*, 18(1):186–208, 1989. `https://doi.org/10.1137/0218012`.

HHK17. Dennis Hofheinz, Kathrin Hövelmanns, and Eike Kiltz. A modular analysis of the Fujisaki-Okamoto transformation. In Yael Kalai and Leonid Reyzin, editors, *TCC 2017: 15th Theory of Cryptography Conference, Part I*, volume 10677 of *Lecture Notes in Computer Science*, pages 341–371, Baltimore, MD, USA, November 12–15, 2017. Springer, Cham, Switzerland. `https://doi.org/10.1007/978-3-319-70500-2_12`.

HKNW25a. Keitaro Hashimoto, Shuichi Katsumata, Guilhem Niot, and Thom Wiggers. Revisiting PQ WireGuard: A comprehensive security analysis with a new design using reinforced KEMs. Cryptology ePrint Archive, Paper 2025/1758, 2025. To appear at IEEE Symposium on Security and Privacy (S&P) 2026. URL: `https://eprint.iacr.org/2025/1758`.

HKNW25b. Keitaro Hashimoto, Shuichi Katsumata, Guilhem Niot, and Thom Wiggers. Revisiting PQ WireGuard: A comprehensive security analysis with a new design using reinforced KEMs. Cryptology ePrint Archive, Paper 2025/1758, 2025. URL: `https://eprint.iacr.org/2025/1758`.

HKSU20. Kathrin Hövelmanns, Eike Kiltz, Sven Schäge, and Dominique Unruh. Generic authenticated key exchange in the quantum random oracle model. In Aggelos Kiayias, Markulf Kohlweiss, Petros Wallden, and Vassilis Zikas, editors, *PKC 2020: 23rd International Conference on Theory and Practice of Public Key Cryptography, Part II*, volume 12111 of *Lecture Notes in Computer Science*, pages 389–422, Edinburgh, UK, May 4–7, 2020. Springer, Cham, Switzerland. `https://doi.org/10.1007/978-3-030-45388-6_14`.

HNS<sup>+</sup>21. Andreas Hülsing, Kai-Chun Ning, Peter Schwabe, Fiona Johanna Weber, and Philip R. Zimmermann. Post-quantum WireGuard. In *2021 IEEE Symposium on Security and Privacy*, pages 304–321, San Francisco, CA, USA, May 24–27, 2021. IEEE Computer Society Press. `https://doi.org/10.1109/SP40001.2021.00030`.

HRS16. Andreas Hülsing, Joost Rijneveld, and Fang Song. Mitigating multi-target attacks in hash-based signatures. In Chen-Mou Cheng, Kai-Min Chung, Giuseppe Persiano, and Bo-Yin Yang, editors, *PKC 2016: 19th International Conference on Theory and Practice of Public Key Cryptography, Part I*, volume 9614 of *Lecture Notes in Computer Science*, pages 387–416, Taipei, Taiwan, March 6–9, 2016. Springer Berlin Heidelberg, Germany. `https://doi.org/10.1007/978-3-662-49384-7_15`.

IEE. IEEE P802.3dj Task Force. IEEE P802.3dj 200 Gb/s, 400 Gb/s, 800 Gb/s, and 1.6 Tb/s Ethernet Task Force. `https://www.ieee802.org/3/dj/index.html`. Accessed: 2026-06-25.

JZC<sup>+</sup>18. Haodong Jiang, Zhenfeng Zhang, Long Chen, Hong Wang, and Zhi Ma. IND-CCA-secure key encapsulation mechanism in the quantum random oracle model, revisited. In Hovav Shacham and Alexandra Boldyreva, editors, *Advances in Cryptology – CRYPTO 2018, Part III*, volume 10993 of *Lecture Notes in Computer Science*, pages 96–125, Santa Barbara, CA, USA, August 19–23, 2018. Springer, Cham, Switzerland. `https://doi.org/10.1007/978-3-319-96878-0_4`.

JZM19. Haodong Jiang, Zhenfeng Zhang, and Zhi Ma. Tighter security proofs for generic key encapsulation mechanism in the quantum random oracle model. In Jintai Ding and Rainer Steinwandt, editors, *Post-Quantum Cryptography - 10th International Conference, PQCrypto 2019*, pages 227–248, Chongqing, China, May 8–10, 2019. Springer, Cham, Switzerland. `https://doi.org/10.1007/978-3-030-25510-7_13`.

<!-- PDF page 102 -->

KHN<sup>+</sup>14. Charlie Kaufman, Paul E. Hoffman, Yoav Nir, Pasi Eronen, and Tero Kivinen. Internet Key Exchange Protocol Version 2 (IKEv2). RFC 7296, October 2014. `https://doi.org/10.17487/RFC7296`.

KKPP20. Shuichi Katsumata, Kris Kwiatkowski, Federico Pintore, and Thomas Prest. Scalable ciphertext compression techniques for post-quantum KEMs and their applications. In Shiho Moriai and Huaxiong Wang, editors, *Advances in Cryptology – ASIACRYPT 2020, Part I*, volume 12491 of *Lecture Notes in Computer Science*, pages 289–320, Daejeon, South Korea, December 7–11, 2020. Springer, Cham, Switzerland. `https://doi.org/10.1007/978-3-030-64837-4_10`.

KLSS23. Duhyeong Kim, Dongwon Lee, Jinyeong Seo, and Yongsoo Song. Toward practical lattice-based proof of knowledge from hint-MLWE. In Helena Handschuh and Anna Lysyanskaya, editors, *Advances in Cryptology – CRYPTO 2023, Part V*, volume 14085 of *Lecture Notes in Computer Science*, pages 549–580, Santa Barbara, CA, USA, August 20–24, 2023. Springer, Cham, Switzerland. `https://doi.org/10.1007/978-3-031-38554-4_18`.

Kra05. Hugo Krawczyk. HMQV: A high-performance secure Diffie-Hellman protocol. In Victor Shoup, editor, *Advances in Cryptology – CRYPTO 2005*, volume 3621 of *Lecture Notes in Computer Science*, pages 546–566, Santa Barbara, CA, USA, August 14–18, 2005. Springer Berlin Heidelberg, Germany. `https://doi.org/10.1007/11535218_33`.

LBES25. Patrick Longa, Joppe W. Bos, Stephan Ehlen, and Douglas Stebila. FrodoKEM: key encapsulation from learning with errors. Internet-Draft draft-longa-cfrg-frodokem-01, Internet Engineering Task Force, September 2025. Work in Progress. URL: `https://datatracker.ietf.org/doc/draft-longa-cfrg-frodokem/01/`.

LHT16. Adam Langley, Mike Hamburg, and Sean Turner. Elliptic Curves for Security. RFC 7748, January 2016. `https://doi.org/10.17487/RFC7748`.

LL23. You Lyu and Shengli Liu. Two-message authenticated key exchange from public-key encryption. In Gene Tsudik, Mauro Conti, Kaitai Liang, and Georgios Smaragdakis, editors, *ESORICS 2023: 28th European Symposium on Research in Computer Security, Part I*, volume 14344 of *Lecture Notes in Computer Science*, pages 414–434, The Hague, The Netherlands, September 25–29, 2023. Springer, Cham, Switzerland. `https://doi.org/10.1007/978-3-031-50594-2_21`.

LLM07. Brian A. LaMacchia, Kristin E. Lauter, and Anton Mityagin. Stronger security of authenticated key exchange. In Willy Susilo, Joseph K. Liu, and Yi Mu, editors, *Provable Security, First International Conference, ProvSec 2007, Wollongong, Australia, November 1-2, 2007, Proceedings*, volume 4784 of *Lecture Notes in Computer Science*, pages 1–16. Springer, 2007. `https://doi.org/10.1007/978-3-540-75670-5\_1`.

LPWZ21. Huanhuan Lian, Tianyu Pan, Huige Wang, and Yunlei Zhao. Identity-based identity-concealed authenticated key exchange. In Elisa Bertino, Haya Shulman, and Michael Waidner, editors, *Computer Security – ESORICS 2021: 26th European Symposium on Research in Computer Security, ESORICS 2021, Darmstadt, Germany, October 4–8, 2021, Proceedings, Part II*, volume 12973 of *Lecture Notes in Computer Science*, pages 651–675, Cham, 2021. Springer. `https://doi.org/10.1007/978-3-030-88428-4_32`.

LS15. Adeline Langlois and Damien Stehlé. Worst-case to average-case reductions for module lattices. *Des. Codes Cryptogr.*, 75(3):565–599, 2015. `https://doi.org/10.1007/S10623-014-9938-4`.

LZS<sup>+</sup>26. Songlin Li, Hengchuan Zou, Shiyu Shen, Yifan Dong, and Yunlei Zhao. BW-KEM: Robust and versatile MLWE-based KEM with Barnes-Wall lattices. In Shi Bai and Edoardo Persichetti, editors, *Public-Key Cryptography – PKC 2026*, volume 16551 of *Lecture Notes in Computer Science*, pages 70–102, Cham, 2026. Springer. `https://doi.org/10.1007/978-3-032-26731-3_3`.

MAB<sup>+</sup>25. Carlos Aguilar Melchor, Nicolas Aragon, Slim Bettaieb, Loïc Bidoux, Olivier Blazy, Jurjen Bos, Jean-Christophe Deneuville, Arnaud Dion, Philippe Gaborit, Jérôme Lacan, Edoardo Persichetti, Jean-Marc Robert, Pascal Véron, and Gilles Zémor. HQC: Hamming Quasi-Cyclic, 2025. Selected by NIST for standardization on Mar. 11, 2025. `https://pqc-hqc.org/`.

Nat17. National Institute of Standards and Technology (NIST). Post-quantum cryptography standardization. `https://www.nist.gov/pqcrypto`, 2017. Created January 3, 2017; last updated December 11, 2025.

Nat24a. National Institute of Standards and Technology. Module-lattice-based digital signature standard (FIPS 204). Federal Information Processing Standards Publication 204, U.S. Department of Commerce, National Institute of Standards and Technology, Gaithersburg, MD, USA, August 2024. `https://doi.org/10.6028/NIST.FIPS.204`.

Nat24b. National Institute of Standards and Technology. Module-lattice-based key-encapsulation mechanism standard (FIPS 203). Federal Information Processing Standards Publication 203, U.S. Department of Commerce, National Institute of Standards and Technology, Gaithersburg, MD, USA, August 2024. `https://doi.org/10.6028/NIST.FIPS.203`.

<!-- PDF page 103 -->

Nat24c. National Institute of Standards and Technology. Stateless hash-based digital signature standard (FIPS 205). Federal Information Processing Standards Publication 205, U.S. Department of Commerce, National Institute of Standards and Technology, Gaithersburg, MD, USA, August 2024. `https://doi.org/10.6028/NIST.FIPS.205`.

NC00. Michael A. Nielsen and Isaac L. Chuang. *Quantum Computation and Quantum Information*. Cambridge University Press, 2 edition, 2000.

PWZ23. Jiaxin Pan, Benedikt Wagner, and Runzhi Zeng. Lattice-based authenticated key exchange with tight security. In Helena Handschuh and Anna Lysyanskaya, editors, *Advances in Cryptology – CRYPTO 2023, Part V*, volume 14085 of *Lecture Notes in Computer Science*, pages 616–647, Santa Barbara, CA, USA, August 20–24, 2023. Springer, Cham, Switzerland. `https://doi.org/10.1007/978-3-031-38554-4_20`.

PZ23. Jiaxin Pan and Runzhi Zeng. A generic construction of tightly secure password-based authenticated key exchange. In Jian Guo and Ron Steinfeld, editors, *Advances in Cryptology – ASIACRYPT 2023, Part VIII*, volume 14445 of *Lecture Notes in Computer Science*, pages 143–175, Guangzhou, China, December 4–8, 2023. Springer, Singapore, Singapore. `https://doi.org/10.1007/978-981-99-8742-9_5`.

Res18. Eric Rescorla. The Transport Layer Security (TLS) Protocol Version 1.3. RFC 8446, August 2018. `https://doi.org/10.17487/RFC8446`.

RSA78. R. L. Rivest, A. Shamir, and L. Adleman. A method for obtaining digital signatures and public-key cryptosystems. *Communications of the ACM*, 21(2):120–126, February 1978. `https://doi.org/10.1145/359340.359342`.

SAB<sup>+</sup>20. Peter Schwabe, Roberto Avanzi, Joppe Bos, Léo Ducas, Eike Kiltz, Tancrède Lepoint, Vadim Lyubashevsky, John M. Schanck, Gregor Seiler, and Damien Stehlé. CRYSTALS-KYBER. Technical report, National Institute of Standards and Technology, 2020. available at `https://csrc.nist.gov/projects/post-quantum-cryptography/post-quantum-cryptography-standardization/round-3-submissions`.

SFG25. Douglas Stebila, Scott Fluhrer, and Shay Gueron. Hybrid key exchange in TLS 1.3. Internet-Draft draft-ietf-tls-hybrid-design-16, Internet Engineering Task Force, September 2025. Work in Progress. URL: `https://datatracker.ietf.org/doc/draft-ietf-tls-hybrid-design/16/`.

Sho94. Peter W. Shor. Algorithms for quantum computation: Discrete logarithms and factoring. In *35th Annual Symposium on Foundations of Computer Science*, pages 124–134, Santa Fe, NM, USA, November 20–22, 1994. IEEE Computer Society Press. `https://doi.org/10.1109/SFCS.1994.365700`.

SSW20. Peter Schwabe, Douglas Stebila, and Thom Wiggers. Post-quantum TLS without handshake signatures. In Jay Ligatti, Xinming Ou, Jonathan Katz, and Giovanni Vigna, editors, *ACM CCS 2020: 27th Conference on Computer and Communications Security*, pages 1461–1480, Virtual Event, USA, November 9–13, 2020. ACM Press. `https://doi.org/10.1145/3372297.3423350`.

WS25. Guilin Wang and Valery Smyslov. KEM-based Authentication for IKEv2 with Post-quantum Security. IETF Internet-Draft, `draft-wang-ipsecme-kem-auth-ikev2-02`, October 2025. Work in Progress, last updated 18 Oct 2025. URL: `https://www.ietf.org/archive/id/draft-wang-ipsecme-kem-auth-ikev2-02.html`.

XLL<sup>+</sup>18. Haiyang Xue, Xianhui Lu, Bao Li, Bei Liang, and Jingnan He. Understanding and constructing AKE via double-key key encapsulation mechanism. In Thomas Peyrin and Steven Galbraith, editors, *Advances in Cryptology – ASIACRYPT 2018, Part II*, volume 11273 of *Lecture Notes in Computer Science*, pages 158–189, Brisbane, Queensland, Australia, December 2–6, 2018. Springer, Cham, Switzerland. `https://doi.org/10.1007/978-3-030-03329-3_6`.

YZ10. Andrew Chi-Chih Yao and Yunlei Zhao. Deniable internet key exchange. In Jianying Zhou and Moti Yung, editors, *Applied Cryptography and Network Security, 8th International Conference, ACNS 2010, Beijing, China, June 22-25, 2010. Proceedings*, volume 6123 of *Lecture Notes in Computer Science*, pages 329–348, 2010. `https://doi.org/10.1007/978-3-642-13708-2\_20`.

YZ13. Andrew Chi-Chih Yao and Yunlei Zhao. OAKE: a new family of implicitly authenticated diffie-hellman protocols. In Ahmad-Reza Sadeghi, Virgil D. Gligor, and Moti Yung, editors, *2013 ACM SIGSAC Conference on Computer and Communications Security, CCS’13, Berlin, Germany, November 4-8, 2013*, pages 1113–1128. ACM, 2013. `https://doi.org/10.1145/2508859.2516695`.

YZ14. Andrew Chi-Chih Yao and Yunlei Zhao. Privacy-preserving authenticated key-exchange over internet. *IEEE Trans. Inf. Forensics Secur.*, 9(1):125–140, 2014. `https://doi.org/10.1109/TIFS.2013.2293457`.

Zha12. Mark Zhandry. Secure identity-based encryption in the quantum random oracle model. In Reihaneh Safavi-Naini and Ran Canetti, editors, *Advances in Cryptology – CRYPTO 2012*, volume 7417 of *Lecture Notes in Computer Science*, pages 758–775, Santa Barbara, CA, USA, August 19–23, 2012. Springer Berlin Heidelberg, Germany. `https://doi.org/10.1007/978-3-642-32009-5_44`.

<!-- PDF page 104 -->

Zha16. Yunlei Zhao. Identity-concealed authenticated encryption and key exchange. In Edgar R. Weippl, Stefan Katzenbeisser, Christopher Kruegel, Andrew C. Myers, and Shai Halevi, editors, *ACM CCS 2016: 23rd Conference on Computer and Communications Security*, pages 1464–1479, Vienna, Austria, October 24–28, 2016. ACM Press. `https://doi.org/10.1145/2976749.2978350`.

Zha19. Mark Zhandry. How to record quantum queries, and applications to quantum indifferentiability. In Alexandra Boldyreva and Daniele Micciancio, editors, *Advances in Cryptology – CRYPTO 2019, Part II*, volume 11693 of *Lecture Notes in Computer Science*, pages 239–268, Santa Barbara, CA, USA, August 18–22, 2019. Springer, Cham, Switzerland. `https://doi.org/10.1007/978-3-030-26951-7_9`.

Zha20. Yunlei Zhao. Identity-based authenticated encryption with identity confidentiality. In Liqun Chen, Ninghui Li, Kaitai Liang, and Steve Schneider, editors, *Computer Security – ESORICS 2020: 25th European Symposium on Research in Computer Security, ESORICS 2020, Guildford, UK, September 14–18, 2020, Proceedings, Part II*, volume 12309 of *Lecture Notes in Computer Science*, pages 633–653, Cham, 2020. Springer. `https://doi.org/10.1007/978-3-030-59013-0_31`.

ZZZ<sup>+</sup>26. Yunlei Zhao, Biming Zhou, Zhixiang Zhao, Yifan Dong, Cheng Huang, and Haodong Jiang. Post-Quantum Internet Key Exchange via Authenticated Forward-Secure KEM. In *Advances in Cryptology – CRYPTO 2026*. Springer, 2026.
