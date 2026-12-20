<!-- PDF page 1 -->

# \(\mathtt{CEDRUS}^{\alpha}\): A Stateless Hash-based Signature Scheme

Siwei Sun, Zhen Qin, Fangyu Zheng, Zhiyu Zhang \
`siweisun.isaac@gmail.com`

29/06/2026

<!-- PDF page 2 -->

<!-- blank page -->

<!-- PDF page 3 -->

## Contents

**Chapter 1 Specification** 11

1.1 Notations and Preliminaries 11

1.1.1 Arrays, Byte Strings, and Integers 12

1.1.2 Encoding Function 12

1.2 \(\mathtt{CEDRUS}^{\alpha}\) Parameters 14

1.3 Cryptographic Functions 15

1.4 The \(\mathtt{CEDRUS}^{\alpha}\) Hypertree 15

1.5 Address Scheme 18

1.6 The One-time Signature (OTS) Scheme 21

1.6.1 OTS Public Key Generation 21

1.6.2 OTS Signature Generation 22

1.6.3 Computing an OTS Public Key From a Signature 22

1.7 eXtended Merkle Signature Scheme (`XMSS`) 23

1.7.1 Generating a Merkle Hash Tree 24

1.7.2 Generating an `XMSS` Signature 24

1.7.3 Computing an `XMSS` Public Key from a `XMSS` Signature 25

1.8 The \(\mathtt{CEDRUS}^{\alpha}\) Hypertree Signature 27

1.8.1 Hypertree Signature Generation 27

1.8.2 Hypertree Signature Verification 27

1.9 The `FORC` Few-time Signature 27

1.9.1 Generating `FORC` Secret Values 29

1.9.2 Computing the Nodes of a `FORC` Tree 29

1.9.3 Generating a `FORC` Signature 30

1.9.4 Computing a `FORC` Public Key from a Signature 30

1.10 The \(\mathtt{CEDRUS}^{\alpha}\) Signature Scheme 32

1.10.1 \(\mathtt{CEDRUS}^{\alpha}\) Key Generation 32

1.10.2 \(\mathtt{CEDRUS}^{\alpha}\) Signature Generation 34

1.10.3 Signature Verification 34

1.11 Parameter Sets and Instantiations 35

**Chapter 2 Design Rationale** 41

2.1 Notations and Preliminaries 41

2.2 The Inhomogeneous `WOTS`\(^{\alpha}\) One-time Signature 42

2.3 The \(\mathtt{CEDRUS}^{\alpha}\) Hypertree 43

<!-- PDF page 4 -->

**Chapter 3 Security Analysis** 45

3.1 Security Reduction 45

3.2 Concrete Security 45

**Chapter 4 Performance Analysis** 47

4.1 Theoretical Performance Analysis 47

4.2 Implementations and Benchmarks 48

**Chapter 5 Feature Overview** 51

5.1 Techniques for Improving the `SPHINCS`\(^{+}\) Framework 51

5.2 Advantages and Limitations 51

**Bibliography** 52

<!-- PDF page 5 -->

## List of Figures

1.1 \(\mathtt{CEDRUS}^{\alpha}\) hypertree 17

1.2 OTS hash address 18

1.3 OTS secret key generation address 18

1.4 OTS public key compression address 19

1.5 `XMSS` tree hash address 19

1.6 FTS tree hash address 19

1.7 FTS public key compression address 20

1.8 `FORC` secret key generation address 20

1.9 `FORC` hash chain address 20

1.10 Inhomogeneous `WOTS`\(^{\alpha}\) signature data format 22

1.11 `XMSS` signature data format for the \(i\)-th layer 24

1.12 Hypertree signature data format 27

1.13 `FORC` signature data format 29

1.14 \(\mathtt{CEDRUS}^{\alpha}\) signature data format 34

<!-- PDF page 6 -->

<!-- blank page -->

<!-- PDF page 7 -->

## List of Tables

1.1 \(\mathtt{CEDRUS}^{\alpha}\) parameter sets 37

1.2 Definition of the functions for \(\mathtt{CEDRUS}^{\alpha}\)-160 and \(\mathtt{CEDRUS}^{\alpha}\)-256 38

1.3 Definition of the functions for \(\mathtt{CEDRUS}^{\alpha}\)-384 \(\mathtt{CEDRUS}^{\alpha}\)-512 39

4.1 A theoretical analysis of the performance of the proposed signature algorithms 49

4.2 Benchmark results for the proposed signature algorithms 49

<!-- PDF page 8 -->

<!-- blank page -->

<!-- PDF page 9 -->

## List of Algorithms

1 \(\mathtt{toInt}(X, n)\) 12

2 \(\mathtt{toByte}(x, n)\) 13

3 \(\rho_{\mathbf{w}}^{s} : [\lvert\mathcal{C}_s(\prod_{j=0}^{l-1}[w_j])\rvert] \to \mathcal{C}_s(\prod_{j=0}^{l-1}[w_j])\) 13

4 \(\mathtt{chain}(\mathfrak{n}, i, s, \mathbf{PK}.\mathrm{seed}, \mathrm{ADRS})\) 21

5 \(\mathtt{pkGen}_{\mathtt{OTS}}(\mathbf{SK}.\mathrm{seed}, \mathbf{PK}.\mathrm{seed}, \mathrm{ADRS})\) 22

6 \(\mathtt{Sign}_{\mathtt{OTS}}(\mathfrak{n}, \mathbf{SK}.\mathrm{seed}, \mathbf{PK}.\mathrm{seed}, \mathrm{ADRS})\) 23

7 \(\mathtt{pkFromSig}_{\mathtt{OTS}}(\mathbf{SIG}_{\mathtt{OTS}}, M, \mathbf{PK}.\mathrm{seed}, \mathrm{ADRS})\) 24

8 \(\mathtt{xmssNode}(\mathbf{SK}.\mathrm{seed}, i, z, \mathbf{PK}.\mathrm{seed}, \mathrm{ADRS})\) 25

9 \(\mathtt{Sign}_{\mathtt{XMSS}}(M, \mathbf{SK}.\mathrm{seed}, \mathtt{idx}, \mathbf{PK}.\mathrm{seed}, \mathrm{ADRS})\) 25

10 \(\mathtt{pkFromSig}_{\mathtt{XMSS}}(\mathtt{idx}, \mathbf{SIG}_{\mathtt{XMSS}}, M, \mathbf{PK}.\mathrm{seed}, \mathrm{ADRS})\) 26

11 \(\mathtt{sign}_{\mathtt{HT}}(M, \mathbf{SK}.\mathrm{seed}, \mathbf{PK}.\mathrm{seed}, \mathtt{idxTree}, \mathtt{idxLeaf})\) 28

12 \(\mathtt{verify}_{\mathtt{HT}}(M, \mathbf{SIG}_{\mathtt{HT}}, \mathbf{PK}.\mathrm{seed}, \mathtt{idxTree}, \mathtt{idxLeaf}, \mathbf{PK}.\mathrm{root})\) 28

13 \(\mathsf{skGenFORC}(\mathbf{SK}.\mathrm{seed}, \mathbf{PK}.\mathrm{seed}, \mathrm{ADRS}, \mathtt{idx})\) 29

14 \(\mathsf{chainFORC}(\mathfrak{n}, i, s, \mathbf{PK}.\mathrm{seed}, \mathrm{ADRS})\) 30

15 \(\mathsf{nodeFORC}(\mathbf{SK}.\mathrm{seed}, i, z, \mathbf{PK}.\mathrm{seed}, \mathrm{ADRS})\) 31

16 \(\mathsf{msgToIndices}(\mathsf{md}, a, \ell, k)\) 31

17 \(\mathsf{signFORC}(\mathsf{md}, \mathbf{SK}.\mathrm{seed}, \mathbf{PK}.\mathrm{seed}, \mathrm{ADRS})\) 32

18 \(\mathsf{pkFromSigFORC}(\sigma_{\mathtt{FORC}}, \mathsf{md}, \mathbf{PK}.\mathrm{seed}, \mathrm{ADRS})\) 33

19 \(\mathtt{keyGen}_{\mathtt{SLH}}(\mathbf{SK}.\mathrm{seed}, \mathbf{SK}.\mathrm{prf}, \mathbf{PK}.\mathrm{seed})\) 34

20 \(\mathtt{signInternal}_{\mathtt{SLH}}(\mathsf{msg}, \mathbf{SK}, \mathtt{addrnd})\) 35

21 \(\mathtt{verifyInternal}_{\mathtt{SLH}}(\mathsf{msg}, \mathbf{SIG}, \mathbf{PK})\) 36

<!-- PDF page 10 -->

<!-- blank page -->

<!-- PDF page 11 -->

## Chapter 1

## Specification

This chapter specifies the stateless hash-based signature scheme \(\mathtt{CEDRUS}^{\alpha}\), and provides instances meeting the security requirement made by the *Call for Proposals for the Next-generation Public-Key Cryptographic Algorithms* from the Institute of Commercial Cryptography Standards of China (NICCS) [1]. The call for proposal requires that the submitted algorithms should provide parameter sets achieving the following security levels:

- Category I: 128-bit classical security and 80-bit quantum security.
- Category II: 256-bit classical security and 128-bit quantum security.
- Category III: 512-bit classical security and 256-bit quantum security.

Parameter sets with 384-bit classical security and 192-bit quantum security is optional. In this chapter, we provides parameter sets for all the security levels listed above, including the optional one. Note that for category I, our parameter set achieves 160-bit classical security and 80-bit quantum security.

### 1.1 Notations and Preliminaries

For a finite set \(\mathbb{G}\), the number of elements in \(\mathbb{G}\) is denoted by \(\lvert\mathbb{G}\rvert\). We use \(\mathbb{Z}_+\) to denote the set of all positive integers and let \(\mathbb{N} = \mathbb{Z}_+ \cup \{0\}\). The set of real numbers is denoted by \(\mathbb{R}\). Let \(\mathbb{F}_2 = \{0, 1\}\) be the binary field and \(\mathbb{B} = \mathbb{F}_2^8\) be the set of all 8-bit strings (bytes). For a positive integer \(w\), \([w]\) is defined to be the set \(\{0, \cdots, w - 1\}\). The Cartesian product of two sets \(A\) and \(B\) is represented by \(A \times B\). For \(\mathbf{w} = (w_0, \cdots, w_{l-1}) \in \mathbb{Z}_+^l\), the set \([w_0] \times \cdots \times [w_{l-1}]\) is abbreviated as \(\prod_{j=0}^{l-1} [w_j]\). When \(w_0 = \cdots = w_{l-1} = w\), \(\prod_{j=0}^{l-1} [w_j] = [w]^l\). For \(i \in \mathbb{N}\) and \(m \in \mathbb{Z}_+\), \(\mathtt{toBin}(i, m)\) is the \(m\)-bit binary representation of \(i\). For example, \(\mathtt{toBin}(5, 8)\) = `00000101`. Let \(x\) be a binary string, \(\mathtt{Int}(x)\) denotes the unsigned integer it represents, \(\mathtt{leadingBits}(x, n)\) denotes the most significant \(n\) bits and \(\mathtt{trailingBits}(x, n)\) denotes the least significant \(n\) bits of \(x\).

To simplify the presentation, we introduce the helper function \(\mathtt{IntSeq}_{\mathbf{w}}(\cdot)\), which converts a binary string or an integer to a sequence of integers. Let \(\mathbf{w} = (w_0, \cdots, w_{v-1}) \in \mathbb{Z}_+^v\) and \(s\) be a \((\log_2 w_0 + \cdots + \log_2 w_{v-1})\)-bit binary string. Then, \(\mathtt{IntSeq}_{\mathbf{w}}(s) = (i_0, \cdots, i_{v-1})\), where \(i_t\) for \(0 \le t < v\) is the non-negative integer represented by the \(\log_2 w_t\)-bit substring formed by the \(((\sum_{j=0}^{t} \log_2 w_j) - \log_2 w_t)\)-th bit to \(((\sum_{j=0}^{t} \log_2 w_j) - 1)\)-th bit segment of \(s\). When the input is a non-negative integer \(k \in \{0, \cdots, 2^{\log_2 w_0 + \cdots + \log_2 w_{v-1}} - 1\}\), \(\mathtt{IntSeq}_{\mathbf{w}}(k)\) should be understood as \(\mathtt{IntSeq}_{\mathbf{w}}(\mathtt{toBin}(k, \log_2 w_0 + \cdots + \log_2 w_{v-1}))\).

<!-- PDF page 12 -->

**Example 1.** Let \(s\) = `101011` be a 6-bit binary string, \(k = 27\) be an integer whose binary representation is `11011`, and \(\mathbf{w} = (4, 8, 2)\). Then, \(\mathtt{IntSeq}_{\mathbf{w}}(s) = (2, 5, 1)\), and \(\mathtt{IntSeq}_{\mathbf{w}}(k) = \mathtt{IntSeq}_{\mathbf{w}}(\mathtt{toBin}(k, 6)) = \mathtt{IntSeq}_{\mathbf{w}}(\mathtt{011011}) = (1, 5, 1)\).

For \(a \in \mathbb{N}\) and \(b \in \mathbb{Z}_+\), \(a \bmod b\) denotes the integer \(i\) in \(\{0, \cdots, b - 1\}\) such that \(a - i\) is divisible by \(b\). In addition, \(a \text{ quo } b\) denotes the integer \(j = \frac{a-i}{b}\).

Let \(l\), \(w_0\), \(\cdots\), \(w_{l-1}\) be positive integers. For \(s \in [1 + \sum_{j=0}^{l-1} (w_j - 1)]\), we define \(\mathcal{C}_s(\prod_{j=0}^{l-1} [w_j])\) to be the set \(\left\{(v_0, \cdots, v_{l-1}) \in \prod_{j=0}^{l-1} [w_j] : \sum_{j=0}^{l-1} v_j = s\right\}\).

#### 1.1.1 Arrays, Byte Strings, and Integers

If \(X\) is a byte string of length \(n\), then \(X[i]\) for \(i \in \{0, \cdots, n-1\}\) will refer to the \(i\)-th element in the string \(X\). If \(X\) is an array of \(m\) \(n\)-byte strings, then \(X[i]\) for \(i \in \{0, \cdots, m-1\}\) will refer to the \(i\)-th \(n\)-byte string in \(X\), and \(X\) will refer to the \(m \cdot n\)-byte string \(X[0] \parallel X[1] \parallel \cdots \parallel X[m-1]\). A byte string may be interpreted as the big-endian representation of an integer. In such cases, a byte string \(X\) of length \(n\) is converted to the integer

\[
X[0] \cdot 256^{n-1} + X[1] \cdot 256^{n-2} + \cdots + X[n-2] \cdot 256 + X[n-1].
\tag{1.1}
\]

Similarly, an integer \(x\) may be converted to a byte string of length \(n\) by finding coefficients \(x_0, x_1, \cdots, x_{n-1} \in \{0, \cdots, 255\}\) such that

\[
x = x_0 \cdot 256^{n-1} + x_1 \cdot 256^{n-2} + \cdots + x_{n-2} \cdot 256 + x_{n-1}
\tag{1.2}
\]

and then setting the byte string to be \(x_0 \parallel \cdots \parallel x_{n-1}\). Algorithm 1 is a function that converts a byte string \(X\) of length \(n\) to an integer, and Algorithm 2 is a function that converts an integer \(x\) to a byte string of length \(n\).

**Algorithm 1:** \(\mathtt{toInt}(X, n)\)

**Input:** An \(n\)-byte string \(X\) \
**Output:** Integer value of \(X\) \
1: \(total \leftarrow 0\) \
2: **for** \(i\) from 0 to \(n - 1\) **do** \
3: &emsp;\(total \leftarrow 256 \cdot total + X[i]\) \
4: **return** \(total\)

#### 1.1.2 Encoding Function

We present an injective encoding from \(\mathbb{F}_2^{8n}\) to \(\mathcal{C}_s(\prod_{j=0}^{l-1} [w_j])\), which will be employed by our inhomogeneous \(\mathtt{WOTS}^{\alpha}\) one-time signature scheme described in Section 1.6. First, we establish a one-to-one mapping \(\rho_{\mathbf{w}}^s : [\lvert\mathcal{C}_s(\prod_{j=0}^{l-1} [w_j])\rvert] \to \mathcal{C}_s(\prod_{j=0}^{l-1} [w_j])\) for \(\mathbf{w} = (w_0, \cdots, w_{l-1}) \in \mathbb{Z}_+^l\) and \(0 \le s \le \left\lfloor \frac{\sum_{i=0}^{l-1} (w_i - 1)}{2} \right\rfloor\).

**Lemma 1.** Let \(l\) be a positive integer, \(\mathbf{w} = (w_0, \cdots, w_{l-1}) \in \mathbb{Z}_+^l\), and \(0 \le s \le \left\lfloor \frac{\sum_{i=0}^{l-1} (w_i - 1)}{2} \right\rfloor\). The mapping \(\rho_{\mathbf{w}}^s\) implemented by Algorithm 3 is bijective.

<!-- PDF page 13 -->

**Algorithm 2:** \(\mathtt{toByte}(x, n)\)

**Input:** In integers \(x\) and \(n\) \
**Output:** An array of \(n\) bytes containing binary representation of \(x\) in big-endian byte-order \
1: \(total \leftarrow x\) \
2: **for** \(i\) from 0 to \(n - 1\) **do** \
3: &emsp;\(S[n - 1 - i] \leftarrow total \bmod 256\) \
4: &emsp;\(total \leftarrow (total \gg 8)\) \
5: **return** \(S\)

*Proof.* See [2].

**Algorithm 3:** \(\rho_{\mathbf{w}}^s : [\lvert\mathcal{C}_s(\prod_{j=0}^{l-1} [w_j])\rvert] \to \mathcal{C}_s(\prod_{j=0}^{l-1} [w_j])\)

**Input:** \(\mathsf{x} \in [\lvert\mathcal{C}_\mathsf{s}(\prod_{j=0}^{l-1} [w_j])\rvert]\) \
**Output:** \(y = \rho_{\mathbf{w}}^s(\mathsf{x}) \in \mathcal{C}_\mathsf{s}(\prod_{j=0}^{l-1} [w_j])\) \
1: \(x \leftarrow \mathsf{x}\) \
2: \(s \leftarrow \mathsf{s}\) \
3: **for** \(i\) from \(l\) to 1 **do** \
4: &emsp;**for** \(u\) from 0 to \(\min(w_{i-1} - 1, s)\) **do** \
5: &emsp;&emsp;**if** \(x \ge \zeta_{\mathbf{w}}(i - 1, s - u)\) **then** \
6: &emsp;&emsp;&emsp;\(x \leftarrow x - \zeta_{\mathbf{w}}(i - 1, s - u)\) \
7: &emsp;&emsp;**else** \
8: &emsp;&emsp;&emsp;\(y_{l-i} \leftarrow u\) \
9: &emsp;&emsp;&emsp;**break** \
10: &emsp;\(s \leftarrow s - y_{l-i}\) \
11: **return** \((y_0, \cdots, y_{l-1})\)

At this point, it is quite straightforward to build an injective encoding \(\tau_{\mathbf{w}}^s : \mathbb{F}_2^{8n} \to \mathcal{C}_s(\prod_{j=0}^{l-1} [w_j])\) with \(\rho_{\mathbf{w}}^s\) when \(\lvert\mathcal{C}_s(\prod_{j=0}^{l-1} [w_j])\rvert \ge \lvert\mathbb{F}_2^{8n}\rvert\). In this encoding, we simply map \(x \in \mathbb{F}_2^{8n}\) to \(\tau_{\mathbf{w}}^s(x) = \rho_{\mathbf{w}}^s(\mathtt{Int}(x))\).

<!-- PDF page 14 -->

### 1.2 \(\mathtt{CEDRUS}^{\alpha}\) Parameters

In our design, the following parameters are used.

- \(n\): The security strength of the signature is \(8n\)-bit with respect to classical attacks. The size of a node of an `XMSS` tree is \(n\)-byte. The node of a hash chain is \(n\)-byte. The size of a node of a `PORS` tree is \(n\)-byte.
- `len`: The hash-chain based one-time signature contains `len` chains.
- \(\mathbf{w} = (w_0, \cdots, w_{\mathtt{len}-1})\): The generalized Winternitz parameter. For \(0 \le i < \mathtt{len}\), the \(i\)-th chain of the one-time signature has \(w_i\) nodes, indexed by \(\{0, \cdots, w_i - 1\}\).
- \(a\): There are \(k\) subtrees for the `FORC` few-time signature with height \(a\).
- \(w'\): There are \(w'\) nodes in a hash chain connecting the a secret value to the leaf node of a `FORC` tree (including the end nodes).
- \(k\): There are \(k\) subtrees for the `FORC` few-time signature with height \(a\).
- \(d\): There are \(d\) layers of `XMSS` trees in the virtual hypertree.
- \(h\): The total height of the virtual hypertree is \(h\).

When the above parameters are given, we can determine the values of the following parameters.

- \(\mathbf{h} = (h_0, \cdots, h_{d-1})\): The height of the `XMSS` tree in layer \(i\) of the virtual hypertree is \(h_i\), and \(h_0 + \cdots + h_{d-1} = h\).
- \(m\): To sign a message \(\mathsf{msg}\), we first hash it to an \(m\)-byte digest with

\[
m = \left\lceil \frac{k \cdot a}{8} \right\rceil + \left\lceil \frac{h - h_0}{8} \right\rceil + \left\lceil \frac{h_0}{8} \right\rceil .
\]

<!-- PDF page 15 -->

### 1.3 Cryptographic Functions

We employ the following functions in our design:

\[
\begin{cases}
\mathbf{F} : \mathbb{B}^n \times \mathbb{B}^{32} \times \mathbb{B}^n \to \mathbb{B}^n \\
\mathbf{H} : \mathbb{B}^n \times \mathbb{B}^{32} \times \mathbb{B}^{2n} \to \mathbb{B}^n \\
\mathbf{T}_l : \mathbb{B}^n \times \mathbb{B}^{32} \times \mathbb{B}^{l \cdot n} \to \mathbb{B}^n, \quad l \in \{\mathtt{len}, k\} \\
\mathbf{PRF}_{\mathtt{MSG}} : \mathbb{B}^n \times \mathbb{B}^n \times \mathbb{B}^* \to \mathbb{B}^n \\
\mathbf{H}_{\mathtt{MSG}} : \mathbb{B}^n \times \mathbb{B}^n \times \mathbb{B}^n \times \mathbb{B}^* \times \mathbb{B}^{n_{\mathtt{ctr}}^{\mathtt{FTS}}} \to \mathbb{B}^m \\
\mathbf{PRF} : \mathbb{B}^n \times \mathbb{B}^n \times \mathbb{B}^{32} \to \mathbb{B}^n
\end{cases}
.
\tag{1.3}
\]

\(\mathbf{F}\) is used to compute the nodes in the hash chains corresponding to the one-time signatures (see Line 5 of Algorithm 4) and the leaves of the `FORC` trees (see Line 7 of Algorithm 15). \(\mathbf{H}\) is used to compute the non-leaf nodes of `XMSS` trees and `FORC` trees (see Line 11 of Algorithm 8 and Line 16 of Algorithm 15). \(\mathbf{T}_{\mathtt{len}}\) is used to compute the compression value of the end nodes of the hash chains for a one-time signature (see Line 13 of Algorithm 5), which is also a leaf node of an `XMSS` tree (see Line 4 of Algorithm 8). \(\mathbf{T}_k\) is used to compute the compression value of the roots of the subtrees of the `FORC` tree (see Line 13 of Algorithm 5). \(\mathbf{H}_{\mathtt{MSG}}\) is used to compute a digest for a massage during the randomized Hash-and-Sign paradigm (see Line 4 of Algorithm 20). \(\mathbf{PRF}_{\mathtt{MSG}}\) is used to compute a random input value for \(\mathbf{H}_{\mathtt{MSG}}\) (see Line 3 of Algorithm 20). \(\mathbf{PRF}\) is used to generate the secret preimages of the one-time signature (see Line 7 of Algorithm 5) and the secret preimages of the `FORC` few-time signature (see Line 6 of Algorithm 13). \(\mathbf{F}\), \(\mathbf{H}\), \(\mathbf{T}_l\), and \(\mathbf{PRF}\) take a 32-byte data structure called address (the format of the address is specified in Section 1.5).

### 1.4 The \(\mathtt{CEDRUS}^{\alpha}\) Hypertree

The \(\mathtt{CEDRUS}^{\alpha}\) signature scheme can be described by a virtual hypertree as shown in Figure 1.1. The hypertree contains \(d\) layers. Layer 0 is the bottom layer and layer \(d - 1\) is the top layer. In each layer there are certain number of perfect binary trees with the same height called `XMSS` trees. Let \(h = h_0 + \cdots + h_{d-1}\) be the total height of the hypertree. In layer 0, there are \(2^{h-h_0}\) `XMSS` trees with height \(h_0\). In layer \(i\), there are \(2^{h-\sum_{u=0}^{i} h_u}\) `XMSS` trees with height \(h_i\). In layer \(d - 1\) (the top layer), there are exactly one `XMSS` tree with height \(h_{d-1}\). Each `XMSS` tree with height \(h_i\) has \(2^{h_i}\) leaves. Each leaf node corresponds to an instance of a one-time signature. Each leaf node in the bottom layer is associated with a `FORS` tree, and thus there are \(2^h\) `FORS` trees. Each `FORS` tree contains \(k\) subtrees with height \(a\). In the hypertree, each `XMSS` tree in layer \(i\) is associated with a leaf node of an `XMSS` tree in layer \(i + 1\). Specifically, for \(0 \le i < d - 1\), the \(j\)-th `XMSS` tree \(\Phi_j^{(i)}\) in layer \(i\) is associated with the \((j \bmod 2^{h_{i+1}})\)-th leaf node of the \((j \text{ quo } 2^{h_{i+1}})\)-th `XMSS` tree in layer \(i+1\).

The secret key of \(\mathtt{CEDRUS}^{\alpha}\) is \((\mathbf{SK}.\mathtt{seed}, \mathbf{SK}.\mathtt{prf}, \mathbf{PK}.\mathtt{root}, \mathbf{PK}.\mathtt{seed}) \in \mathbb{B}^n \times \mathbb{B}^n \times \mathbb{B}^n \times \mathbb{B}^n\), and the public key is \((\mathbf{PK}.\mathtt{root}, \mathbf{PK}.\mathtt{seed}) \in \mathbb{B}^n \times \mathbb{B}^n\), where \(\mathbf{SK}.\mathtt{seed}\) and \(\mathbf{SK}.\mathtt{prf}\) are private, \(\mathbf{PK}.\mathtt{root}\) is the root of the `XMSS` tree in the top layer, and \(\mathbf{PK}.\mathtt{seed}\) is public. To sign a message \(\mathsf{msg} \in \mathbb{F}_2^*\), we first compute \(\mathbf{R} = \mathbf{PRF}_{\mathtt{MSG}}(\mathbf{SK}.\mathtt{prf}, \mathtt{optRand}, \mathsf{msg})\). Then, we hash the message to obtain the

\[
\mathtt{digest} = \mathbf{H}_{\mathtt{MSG}}(\mathbf{R}, \mathbf{PK}.\mathtt{seed}, \mathbf{PK}.\mathtt{root}, \mathsf{msg}),
\]

<!-- PDF page 16 -->

where `optRand` is \(\mathbf{PK}.\mathtt{seed}\) or a fresh random value. For the former case, \(\mathtt{CEDRUS}^{\alpha}\) is a deterministic signature. Then, we divide the \(m\)-byte `digest` into 3 segments. The size of the 0th segment is \(\lceil \frac{k \cdot a}{8} \rceil\)-byte, the size of the 1st segment is \(\lceil \frac{h - h_0}{8} \rceil\)-byte, and the size of the 2nd segment is \(\lceil \frac{h_0}{8} \rceil\)-byte. The 1st segment is used to select one `XMSS` tree in the bottom layer, and the 2nd segment is used to select one leaf of the selected `XMSS` tree. Let \(\mathsf{md}\) be the 1st segment. Let the selected leaf node be the `idxLeaf`-th leaf of the `idxTree`-th `XMSS` tree in the bottom layer. Denote the \(j\)-th `XMSS` tree in layer \(i\) by \(\Phi_j^{(i)}\). We first sign \(\mathsf{md}\) with the `FORS` instance associated with the \(t_0\)-th leaf of the `XMSS` tree \(\Phi_{j_0}^{(0)}\), where \(j_0\) = `idxTree`，\(t_0\) = `idxLeaf`. Next, we sign the public key of the `FORS` instance with the OTS corresponding to the \(t_0\)-th leaf node of \(\Phi_{j_0}^{(0)}\). Then, we sign the root of \(\Phi_{j_0}^{(0)}\) with the OTS corresponding to the \(t_1\)-th leaf node of \(\Phi_{j_1}^{(1)}\), \(\cdots\), and sign the root of \(\Phi_{j_{d-3}}^{(d-3)}\) with the OTS corresponding to the \(t_{d-2}\)-th leaf node of \(\Phi_{j_{d-2}}^{(d-2)}\). Finally, we sign the root of \(\Phi_{j_{d-2}}^{(d-2)}\) with the OTS corresponding to the \(t_{d-1}\)-th leaf node of \(\Phi_{j_{d-1}}^{(d-1)}\), where \(j_{k+1} = j_k \text{ quo } 2^{h_{k+1}}\), and \(t_{k+1} = j_k \bmod 2^{h_{k+1}}\) (\(0 \le k < d\)).

<!-- PDF page 17 -->

**Figure 1.1:** \(\mathtt{CEDRUS}^{\alpha}\) hypertree

> **[Figure description]**
> Hypertree diagram with three layers of binary trees (grey circular nodes), stacked top to bottom, separated by dashed horizontal lines. Text labels: "Layer 2" (right of the top tree), "Layer 1" (right of the middle tree), "Layer 0" (left of the bottom tree), "OTS" (three times, one next to each one-time signature column block), "FORC" (left of the bottom subtree structure), "Subtree 0", "Subtree 1", "Subtree 2".
>
> - Layer 2: one perfect binary tree of height 3 (1 root, 2, 4 and 8 leaf nodes). A dashed vertical line runs from its third leaf (from the left) down to an "OTS" block.
> - OTS block between Layer 2 and Layer 1: 5 vertical hash chains (columns) of 4 black dots each, connected by thin vertical lines; the middle column is connected by a dashed line up to the third leaf of the Layer 2 tree and down to the root of the Layer 1 tree.
> - Layer 1: one perfect binary tree of height 4 (1 root, 2, 4, 8 and 16 leaf nodes). A dashed vertical line runs from its 13th leaf (from the left) down to an "OTS" block.
> - OTS block between Layer 1 and Layer 0: 5 vertical chains of 4 black dots each; the middle chain is connected by a dashed line to the Layer 1 leaf above and the Layer 0 root below.
> - Layer 0: one perfect binary tree of height 4 (1 root, 2, 4, 8 and 16 leaf nodes). A dashed vertical line runs from its 9th leaf (from the left) down to an "OTS" block.
> - OTS block below Layer 0: 5 vertical chains of 4 black dots each; the middle chain is connected by a dashed line to the Layer 0 leaf above and to the "FORC" tree root below.
> - FORC tree: a root node (white circle) with three children, the roots of "Subtree 0", "Subtree 1" and "Subtree 2" (thin lines). Each subtree is a perfect binary tree of height 3 (root, 2, 4 and 8 nodes at the leaf level, drawn as white circles). Below each of the 8 leaf-level nodes of each subtree hangs a vertical hash chain of 3 further white circles, connected by upward arrows (4 nodes per chain in total, 24 chains in total). Some nodes are highlighted: red nodes and blue nodes.
>   - Subtree 0: red nodes are the right child of the root, the leftmost depth-2 node, and the 4th leaf-level node; one blue node is the second node (counting from the top) of the chain under the 3rd leaf-level node.
>   - Subtree 1: red nodes are the left child of the root, the 3rd depth-2 node, and the 8th leaf-level node; one blue node is the third node (counting from the top) of the chain under the 7th leaf-level node.
>   - Subtree 2: red nodes are the left child of the root, the 4th depth-2 node, and the 6th leaf-level node; one blue node is the 5th leaf-level node.
>   - Arrows and line weights in the FORC subtrees: in each chain the 4 circles are joined by short upward arrows (arrowheads pointing to the circle above, toward the leaf-level node). The chain under the 4th leaf-level node of Subtree 0 and the chain under the 2nd leaf-level node of Subtree 2 are drawn with thicker lines than the other chains.
>   - Node colours: grey filled circles in Layers 0 to 2; white circles for the FORC tree and its chains; black dots for the OTS chain nodes; red and blue circles as listed above (in Subtree 2 the blue node is itself a leaf-level node, with a white chain of 3 circles under it; in Subtrees 0 and 1 the blue nodes are inside chains).
>   - Dashed connectors: Layer 2 third leaf to the middle column of the first OTS block and on to the Layer 1 root; Layer 1 13th leaf to the middle column of the second OTS block and on to the Layer 0 root; Layer 0 9th leaf to the middle column of the third OTS block and on to the FORC root.

<!-- PDF page 18 -->

### 1.5 Address Scheme

The functions \(\mathbf{F}\), \(\mathbf{H}\), \(\mathbf{PRF}\) and \(\mathbf{T}_l\) for \(l \in \{\mathtt{len}, k\}\) described in Section 1.3 take a 32-byte address ADRS as input. An ADRS consists of public values indicating the position of the data element within the virtual hypertree being computed by the functions. A different ADRS value is used for each call to each function. The structure of an ADRS conforms to word boundaries, with each word being 4 bytes long and the values of the data fields in ADRS are encoded as unsigned integers. There are 7 different types of addresses. These 7 types of ADRS share 3 common fields, including `layerAddr`, `treeAddr` and `addrType`. \(\mathtt{layerAddr} \in \{0, \cdots, d-1\}\) takes 4 bytes, encoding the layer number of the data element being computed, with 0th layer being the bottom layer and \((d-1)\)-th layer being the top layer. `treeAddr` takes 12 bytes which indicates the index of the `XMSS` tree in a specific layer. If \(\mathtt{layerAddr} = i\) for an address data structure, then the range of its `treeAddr` is \(\{0, 1, \cdots, 2^{h-\sum_{j=0}^{i} h_j} - 1\}\). `addrType` takes 4 bytes, indicating the type of the address, whose range is \(\{\mathtt{OTS\_HASH} = \mathtt{0x00}, \mathtt{OTS\_PK} = \mathtt{0x01}, \mathtt{XMSS\_TREE} = \mathtt{0x02}, \mathtt{FORS\_TREE} = \mathtt{0x03}, \mathtt{FORS\_ROOT} = \mathtt{0x04}, \mathtt{OTS\_PRF} = \mathtt{0x05}, \mathtt{FTS\_PRF} = \mathtt{0x06}, \mathtt{FTS\_CHAIN} = \mathtt{0x07}\}\), where \(\mathtt{OTS\_HASH} = \mathtt{0x00}\) corresponds to an OTS hash address (see Figure 1.2), \(\mathtt{OTS\_PRF} = \mathtt{0x05}\) corresponds to an OTS secret key generation address (see Figure 1.3), \(\mathtt{OTS\_PK} = \mathtt{0x01}\) corresponds to an OTS public key compression address (see Figure 1.4), \(\mathtt{XMSS\_TREE} = \mathtt{0x02}\) corresponds to an `XMSS` tree hash address (see Figure 1.5), \(\mathtt{FORS\_TREE} = \mathtt{0x03}\) corresponds to an FTS tree hash address (see Figure 1.6), \(\mathtt{FTS\_ROOT} = \mathtt{0x04}\) corresponds to an FTS public key compression address (see Figure 1.7), \(\mathtt{FTS\_PRF} = \mathtt{0x06}\) corresponds to an FTS secret key generation address (see Figure 1.8), and \(\mathtt{FTS\_CHAIN} = \mathtt{0x07}\) corresponds to an FTS hash chain address (see Figure 1.9).

> **[Figure description]**
> Address layout diagram of boxes, two rows, left edges aligned. Row 1 (top): box "layerAddr" (left, same width as the box below it) and a wide box "treeAddr" that spans the full width of the three right-hand boxes of row 2. Row 2 (bottom), left to right: box "addrType = 0x00" (under "layerAddr"), box "keyPairAddr", box "chainAddr", box "hashAddr" (these three under "treeAddr"). Per the text, layerAddr is 4 bytes, treeAddr 12 bytes and addrType 4 bytes (words of 4 bytes); the box widths themselves carry no further numbers.

**Figure 1.2:** OTS hash address

As shown in Figure 1.2, \(\mathtt{addrType} = \mathtt{OTS\_HASH} = \mathtt{0x00}\) for an OTS hash address. An OTS hash address is used as input to \(\mathbf{F}\) for computing the hash chains of OTS signatures (see Line 1 and Line 5 of Algorithm 4). Let \(\mathtt{layerAddr} = i\). The value of `keyPairAddr` indicates the index of the leaf of an `XMSS` tree with which the OTS instance concerned is associated, and its range is \(\{0, 1, \cdots, 2^{h_i} - 1\}\). The value of `chainAddr` determines the index of the hash chain being computed, whose range is \(\{0, 1, \cdots, \mathtt{len} - 1\}\). Let \(\mathtt{chainAddr} = j\). `hashAddr` indicated the relative position of a node being computed within a specific hash chain, whose range is \(\{0, 1, \cdots, w_j - 2\}\).

> **[Figure description]**
> Address layout diagram of boxes, two rows, left edges aligned. Row 1 (top): box "layerAddr" (left, same width as the box below it) and a wide box "treeAddr" that spans the full width of the three right-hand boxes of row 2. Row 2 (bottom), left to right: box "addrType = 0x05" (under "layerAddr"), box "keyPairAddr", box "chainAddr", box "hashAddr = 0" (these three under "treeAddr"). Per the text, layerAddr is 4 bytes, treeAddr 12 bytes and addrType 4 bytes (words of 4 bytes); the box widths themselves carry no further numbers.

**Figure 1.3:** OTS secret key generation address

As shown in Figure 1.3, \(\mathtt{addrType} = \mathtt{OTS\_PRF} = \mathtt{0x05}\) for an OTS secret key generation address. \(\mathbf{PRF}\) takes an OTS secret key generation address as input when computing the array of secret preimage elements of an OTS instance based on the secret seed \(\mathbf{SK}.\mathtt{seed}\) of the \(\mathtt{CEDRUS}^{\alpha}\) secret key (see Line 3 and Line 7 of Algorithm 5). Let \(\mathtt{layerAddr} = i\). For

<!-- PDF page 19 -->

an OTS secret key generation address, the value of `keyPairAddr` indicates the index of the leaf of an `XMSS` tree with which the OTS instance concerned is associated, whose range is \(\{0, 1, \cdots, 2^{h_i} - 1\}\). The value of `chainAddr` determines the index of the hash chain being computed, whose range is \(\{0, 1, \cdots, \mathtt{len} - 1\}\). The value of `hashAddr` is always set to 0 for an OTS secret key generation address.

**Figure 1.4:** OTS public key compression address

> **[Figure description]** Address layout (the address ADRS) drawn as two rows of boxes; the bottom row is aligned under the top row. No byte widths are printed in the figure.
>
> | Row | Box (left to right) | Printed label | Position |
> | --- | --- | --- | --- |
> | Top | 1 | `layerAddr` | narrow box (left) |
> | Top | 2 | `treeAddr` | wide box spanning the right part of the row |
> | Bottom | 1 | `addrType = 0x01` | under `layerAddr` |
> | Bottom | 2 | `keyPairAddr` | first box under `treeAddr` |
> | Bottom | 3 | \(padding = 0\) | wide box (about twice the width of `keyPairAddr`) under the right part of `treeAddr` |
>
> Reading order left to right: `layerAddr`, `treeAddr` on top; `addrType = 0x01`, `keyPairAddr`, \(padding = 0\) below.

As shown in Figure 1.4, `addrType` = `OTS_PK` = `0x01` for an OTS public key compression address. \(\mathbf{T}_{\mathtt{len}}\) takes an OTS public key compression address as input when compressing the end nodes of the hash chains of an OTS instance to an \(n\)-byte value, which corresponds to a leaf of an `XMSS` tree (see Line 11 and Line 13 of Algorithm 5). Let `layerAddr` = \(i\). For an OTS public key compression address, the value of `keyPairAddr` indicates the index of the leaf of an `XMSS` tree with which the OTS instance concerned is associated, whose range is \(\{0, 1, \cdots, 2^{h_i} - 1\}\). The last 8 bytes of the address ADRS are set to 0.

**Figure 1.5:** `XMSS` tree hash address

> **[Figure description]** Address layout (the address ADRS) drawn as two rows of boxes; the bottom row is aligned under the top row. No byte widths are printed in the figure.
>
> | Row | Box (left to right) | Printed label | Position |
> | --- | --- | --- | --- |
> | Top | 1 | `layerAddr` | narrow box (left) |
> | Top | 2 | `treeAddr` | wide box spanning the right part of the row |
> | Bottom | 1 | `addrType = 0x02` | under `layerAddr` |
> | Bottom | 2 | \(padding = 0\) | first box under `treeAddr` |
> | Bottom | 3 | `treeHeight` | second box under `treeAddr` |
> | Bottom | 4 | `treeIndex` | third box under `treeAddr` |
>
> The three bottom boxes right of `addrType` together lie under `treeAddr`.

As shown in Figure 1.5, `addrType` = `XMSS_TREE` = `0x02` for an `XMSS` tree hash address. To construct the `XMSS` trees in the \(\mathtt{CEDRUS}^{\alpha}\) hypertree, \(\mathbf{H}\) takes an `XMSS` tree hash address as input (see Line 8 and Line 11 of Algorithm 8). Let `layerAddr` = \(i\). For an `XMSS` tree hash address, the value of `treeHeight` indicates the height of the nodes being computed by \(\mathbf{H}\) within an `XMSS` tree, whose range is \(\{1, \cdots, h_i\}\). The height of the root node is \(h_i\). The nodes with height 0 (i.e., the leaves) are not computed by \(\mathbf{H}\). Instead, they are computed with \(\mathbf{F}\). The value of `treeIndex` determines the position of the node being computed within the \(\hbar\)-th level (formed by the nodes with height \(\hbar\)) of an `XMSS` tree, whose range is \(\{0, \cdots, 2^{h_i - \hbar}\}\).

**Figure 1.6:** FTS tree hash address

> **[Figure description]** Address layout (the address ADRS) drawn as two rows of boxes; the bottom row is aligned under the top row. No byte widths are printed in the figure.
>
> | Row | Box (left to right) | Printed label | Position |
> | --- | --- | --- | --- |
> | Top | 1 | `layerAddr` | narrow box (left) |
> | Top | 2 | `treeAddr` | wide box spanning the right part of the row |
> | Bottom | 1 | `addrType = 0x03` | under `layerAddr` |
> | Bottom | 2 | `keyPairAddr` | first box under `treeAddr` |
> | Bottom | 3 | `treeHeight` | second box under `treeAddr` |
> | Bottom | 4 | `treeIndex` | third box under `treeAddr` |
>
> The three bottom boxes right of `addrType` together lie under `treeAddr`.

As shown in Figure 1.6, `addrType` = `FTS_TREE` = `0x03` for an `FORC` tree hash address. \(\mathbf{H}\) or \(\mathbf{F}\) takes an `FORC` tree hash address as input to compute the nodes of an FTS tree, where \(\mathbf{H}\) is used to compute the interior nodes and \(\mathbf{F}\) is used to compute the leaf nodes (see Algorithm 15). For an `FORC` tree hash address, `layerAddr` = 0, `treeAddr` \(\in \{0, \cdots, 2^{h - h_0} - 1\}\), and the value of `keyPairAddr` indicates the index of the leaf of an `XMSS` tree with which the FTS instance concerned is associated, whose range is \(\{0, 1, \cdots, 2^{h_0} - 1\}\). The value of `treeHeight` indicates the height of the node being computed within an `FORC` tree, whose

<!-- PDF page 20 -->

range is \(\{0, \cdots, a\}\). Note that the height of the root node is \(a\) and the nodes with height 0 are leaf nodes. Let `treeHeight` = \(z\). The value of `treeIndex` indicates the position of the node being computed within a specific level, whose range is \(\{0, \cdots, k \cdot 2^{a - z} - 1\}\).

**Figure 1.7:** FTS public key compression address

> **[Figure description]** Address layout (the address ADRS) drawn as two rows of boxes; the bottom row is aligned under the top row. No byte widths are printed in the figure.
>
> | Row | Box (left to right) | Printed label | Position |
> | --- | --- | --- | --- |
> | Top | 1 | `layerAddr` | narrow box (left) |
> | Top | 2 | `treeAddr` | wide box spanning the right part of the row |
> | Bottom | 1 | `addrType = 0x04` | under `layerAddr` |
> | Bottom | 2 | `keyPairAddr` | first box under `treeAddr` |
> | Bottom | 3 | \(padding = 0\) | wide box (about twice the width of `keyPairAddr`) under the right part of `treeAddr` |
>
> Reading order left to right: `layerAddr`, `treeAddr` on top; `addrType = 0x04`, `keyPairAddr`, \(padding = 0\) below.

As shown in Figure 1.7, `addrType` = `FTS_ROOT` = `0x04` for an `FORC` public key compression address. \(\mathbf{T}_k\) takes an `FORC` public key compression address as input to compute the root of an `FORC` instance (see Line 26 of Algorithm 18). For an `FORC` public key compression address, `layerAddr` = 0, `treeAddr` \(\in \{0, \cdots, 2^{h - h_0} - 1\}\), and `treeHeight` = 0. The value of `keyPairAddr` indicates the index of the leaf of an `XMSS` tree with which the FTS instance concerned is associated, whose range is \(\{0, 1, \cdots, 2^{h_0} - 1\}\).

**Figure 1.8:** `FORC` secret key generation address

> **[Figure description]** Address layout (the address ADRS) drawn as two rows of boxes; the bottom row is aligned under the top row. No byte widths are printed in the figure.
>
> | Row | Box (left to right) | Printed label | Position |
> | --- | --- | --- | --- |
> | Top | 1 | `layerAddr` | narrow box (left) |
> | Top | 2 | `treeAddr` | wide box spanning the right part of the row |
> | Bottom | 1 | `addrType = 0x06` | under `layerAddr` |
> | Bottom | 2 | `keyPairAddr` | first box under `treeAddr` |
> | Bottom | 3 | `chainAddr` | second box under `treeAddr` |
> | Bottom | 4 | `hashAddr=0` | third box under `treeAddr` |
>
> The three bottom boxes right of `addrType` together lie under `treeAddr`.

As shown in Figure 1.8, `addrType` = `FTS_PRF` = `0x06` for an `FORC` secret key generation address. \(\mathbf{PRF}\) takes an `FORC` secret key generation address as input to compute the secret values of an `FORC` instance (see Line 6 of Algorithm 13). For an `FORC` secret key generation address, `layerAddr` = 0, `treeAddr` \(\in \{0, \cdots, 2^{h - h_0} - 1\}\), and `hashAddr` = 0. The value of `keyPairAddr` indicates the index of the leaf of an `XMSS` tree with which the FTS instance concerned is associated, whose range is \(\{0, 1, \cdots, 2^{h_0} - 1\}\). The value of `chainAddr` indicates the index of the secret value being computed, whose range is \(\{0, \cdots, k \cdot 2^a - 1\}\).

**Figure 1.9:** `FORC` hash chain address

> **[Figure description]** Address layout (the address ADRS) drawn as two rows of boxes; the bottom row is aligned under the top row. No byte widths are printed in the figure.
>
> | Row | Box (left to right) | Printed label | Position |
> | --- | --- | --- | --- |
> | Top | 1 | `layerAddr` | narrow box (left) |
> | Top | 2 | `treeAddr` | wide box spanning the right part of the row |
> | Bottom | 1 | `addrType = 0x07` | under `layerAddr` |
> | Bottom | 2 | `keyPairAddr` | first box under `treeAddr` |
> | Bottom | 3 | `chainAddr` | second box under `treeAddr` |
> | Bottom | 4 | `hashAddr` | third box under `treeAddr` |
>
> The three bottom boxes right of `addrType` together lie under `treeAddr`.

As shown in Figure 1.9, `addrType` = `FTS_CHAIN` = `0x07` for an `FORC` hash chain address. An `FORC` hash chain address is used as input to \(\mathbf{F}\) for computing the hash chains of `FORC` signatures (see Line 7 of Algorithm 15). For an `FORC` hash chain address, `layerAddr` = 0, `treeAddr` \(\in \{0, \cdots, 2^{h - h_0} - 1\}\). The value of `keyPairAddr` indicates the index of the leaf of an `XMSS` tree with which the FTS instance concerned is associated, whose range is \(\{0, 1, \cdots, 2^{h_0} - 1\}\). The value of `chainAddr` indicates the index of the chain being computed, whose range is \(\{0, \cdots, k \cdot 2^a - 1\}\). The value of `hashAddr` indicates the relative position of a node being computed within a specific hash chain, whose range is \(\{1, \cdots, w' - 1\}\).

<!-- PDF page 21 -->

### 1.6 The One-time Signature (OTS) Scheme

This section presents the inhomogeneous \(\mathtt{WOTS}^{\alpha}\) one-time signature scheme, which is an inhomogeneous variant [2] of \(\mathtt{WOTS}^{\alpha}\) [3]. Inhomogeneous \(\mathtt{WOTS}^{\alpha}\) uses three parameters, including \(n\), `len`, and \(\mathbf{w} = (w_0, \cdots, w_{\mathtt{len}-1})\). The security parameter \(n\) is the length in bytes of the messages that may be signed as well as the length of the private key elements, public key elements, and signature elements. The 2nd parameter `len` indicates the number of hash chains as well as the number of \(n\)-byte private key elements in the inhomogeneous \(\mathtt{WOTS}^{\alpha}\). \(\mathbf{w} = (w_0, \cdots, w_{\mathtt{len}-1})\) is the generalized Winternitz parameter, indicating that there are \(w_j\) nodes in the \(j\)-th hash chain.

An inhomogeneous \(\mathtt{WOTS}^{\alpha}\) private key consists of `len` secret \(n\)-byte values. In \(\mathtt{CEDRUS}^{\alpha}\), these are all generated from an \(n\)-byte secret seed \(\mathbf{SK}.\mathtt{seed}\) using \(\mathbf{PRF}\). Hash chains of different lengths are then created from the secret values using a chaining function, and the end nodes from each of the chains are hashed to derive the inhomogeneous \(\mathtt{WOTS}^{\alpha}\) public key. The hash chains are computed by the `chain` function given by Algorithm 4. The `chain` function takes an \(n\)-byte string \(\mathfrak{n}\) and integers \(s\) and \(i\) (where \(i + s < w\)) as input and returns the result of iterating a hash function \(\mathbf{F}\) on the input \(s\) times, starting from an index of \(i\). The `chain` function also requires as input \(\mathbf{PK}.\mathtt{seed}\), which is part of the \(\mathtt{CEDRUS}^{\alpha}\) public key, and an address ADRS. The type in ADRS must be set to `OTS_HASH`, and the layer address, tree address, key pair address, and chain address must be set to the address of the chain being computed. The `chain` function updates the hash address in ADRS with each iteration to specify the current position in the chain prior to ADRS's use in \(\mathbf{F}\).

**Algorithm 4:** `chain`(\(\mathfrak{n}, i, s, \mathbf{PK}.\mathtt{seed}\), ADRS)

**Input:** An \(n\)-byte element \(\mathfrak{n}\), starting index \(i\), number of steps \(s\), the public seed \(\mathbf{PK}.\mathtt{seed}\), and the address ADRS \
**Output:** An \(n\)-byte element (a node of the hash chain)

1: **ASSERT** ADRS.`addrType` = `OTS_Hash` \
2: \(tmp \leftarrow \mathfrak{n}\) \
3: **for** \(j\) from \(i\) to \(i + s - 1\) **do** \
4: &emsp;ADRS.`setHashAddress`(\(j\)) \
5: &emsp;\(tmp \leftarrow \mathbf{F}(\mathbf{PK}.\mathtt{seed}, \text{ADRS}, tmp)\) \
6: **return** \(tmp\)

#### 1.6.1 OTS Public Key Generation

The \(\mathtt{pkGen}_{\mathtt{OTS}}\) function given by Algorithm 5 generates the \(\mathtt{WOTS}^{\alpha}\) public keys. It takes \(\mathbf{SK}.\mathtt{seed}\) and \(\mathbf{PK}.\mathtt{seed}\) from the \(\mathtt{WOTS}^{\alpha}\) private key and an address as input. The type in the address ADRS must be set to `OTS_HASH`, and the layer address, tree address, and key pair address must encode the address of the \(\mathtt{WOTS}^{\alpha}\) public key to be generated. Lines 5 through 9 in Algorithm 5 generate the end nodes of the hash chains. For each of the `len` end nodes, the corresponding secret value is generated in line 7, and the `chain` function is called to compute the end node of the hash chain. Once the `len` end nodes are computed, they are compressed into a single \(n\)-byte value in lines 10 through 13.

<!-- PDF page 22 -->

**Algorithm 5** \(\mathtt{pkGen}_{\mathtt{OTS}}(\mathbf{SK}.\mathtt{seed}, \mathbf{PK}.\mathtt{seed}, \text{ADRS})\)

**Input:** Secret seed \(\mathbf{SK}.\mathtt{seed}\), public seed \(\mathbf{PK}.\mathtt{seed}\), the address ADRS \
**Output:** The \(n\)-byte public key of the OTS (a leaf node of an `XMSS` tree)

1: **ASSERT** \(\text{ADRS}.\mathtt{addrType} = \mathtt{OTS\_Hash}\) \
2: \(\mathsf{skADRS} \leftarrow \text{ADRS}\) \
3: \(\mathsf{skADRS.setTypeAndClear}(\mathtt{OTS\_PRF})\) \
4: \(\mathsf{skADRS.setKeyPairAddress}(\text{ADRS}.\mathtt{getKeyPairAddress}())\) \
5: **for** \(i\) from 0 to \(\mathtt{len} - 1\) **do** \
6: &emsp;\(\mathsf{skADRS.setChainAddress}(i)\) \
7: &emsp;\(sk \leftarrow \mathbf{PRF}(\mathbf{PK}.\mathsf{seed}, \mathbf{SK}.\mathsf{seed}, \mathsf{skADRS})\) \
8: &emsp;\(\text{ADRS}.\mathtt{setChainAddress}(i)\) \
9: &emsp;\(tmp[i] \leftarrow \mathtt{chain}(sk, 0, w_i - 1, \mathbf{PK}.\mathsf{seed}, \text{ADRS})\) \
10: \(\mathsf{otspkADRS} \leftarrow \text{ADRS}\) \
11: \(\mathsf{otspkADRS.setTypeAndClear}(\mathtt{OTS\_PK})\) \
12: \(\mathsf{otspkADRS.setKeyPairAddress}(\text{ADRS}.\mathtt{getKeyPairAddress}())\) \
13: \(pk \leftarrow \mathbf{T}_{\mathtt{len}}(\mathbf{PK}.\mathsf{seed}, \mathsf{otspkADRS}, tmp)\) \
14: **return** \(pk\)

**Figure 1.10:** Inhomogeneous \(\mathtt{WOTS}^{\alpha}\) signature data format

> **[Figure description]** A single column of 3 equally wide, equally tall boxes stacked vertically, listed top to bottom (each box contains one centred line of text):
>
> 1. "One node in chain 0 (\(n\) bytes)"
> 2. "\(\cdots\) \(\cdots\)"
> 3. "One node in chain \(\mathtt{len} - 1\) (\(n\) bytes)"

#### 1.6.2 OTS Signature Generation

An inhomogeneous \(\mathtt{WOTS}^{\alpha}\) signature is a \(\mathtt{len} \cdot n\)-byte string, containing an array of `len` \(n\)-byte strings as shown in Figure 1.10. The \(\mathtt{Sign}_{\mathtt{OTS}}\) function given by Algorithm 6 generates the inhomogeneous \(\mathtt{WOTS}^{\alpha}\) signature. In addition to the \(n\)-byte message to be signed, \(\mathtt{Sign}_{\mathtt{OTS}}\) takes \(\mathbf{SK}.\mathtt{seed}\) and \(\mathbf{PK}.\mathtt{seed}\) from the \(\mathtt{CEDRUS}^{\alpha}\) private key and an address as input. The type in the address ADRS must be set to `OTS_HASH`, and the layer address, tree address, and key pair address must encode the address of the \(\mathtt{WOTS}^{\alpha}\) key that is used to sign the message. \(\mathtt{Sign}_{\mathtt{OTS}}\) encodes the \(n\)-byte message \(\mathfrak{n}\) into a vector \((s_0, \cdots, s_{\mathtt{len}-1})\) of `len` integers in \([w_0] \times \cdots [w_{\mathtt{len}-1}]\) (Line 5). For each of the `len` integers, Lines 10 through 13 compute the node in the hash chain that corresponds to the integer. The inhomogeneous \(\mathtt{WOTS}^{\alpha}\) signature contains the `len` computed \(n\)-byte nodes.

#### 1.6.3 Computing an OTS Public Key From a Signature

Verifying a \(\mathtt{WOTS}^{\alpha}\) signature involves computing a public-key value from a message and signature value. Verification succeeds if the correct public-key value is computed, which is determined by using the computed public-key value along with other information to compute a candidate \(\mathbf{PK}.\mathtt{root}\) value and then comparing that value to the known value of \(\mathbf{PK}.\mathtt{root}\) from the \(\mathtt{CEDRUS}^{\alpha}\) public key. This section describes \(\mathtt{pkFromSig}_{\mathtt{OTS}}\) (Algorithm 7), a function

<!-- PDF page 23 -->

**Algorithm 6** \(\mathtt{Sign}_{\mathtt{OTS}}(\mathfrak{n}, \mathbf{SK}.\mathtt{seed}, \mathbf{PK}.\mathtt{seed}, \text{ADRS})\)

**Input:** An \(n\)-byte element \(\mathfrak{n}\) (typically the root of an `XMSS` tree or `PORS` tree), Secret seed \(\mathbf{SK}.\mathtt{seed}\), public seed \(\mathbf{PK}.\mathtt{seed}\), and the address ADRS \
**Output:** OTS signature

1: \(\mathsf{rootHashAddr} \leftarrow \text{ADRS}\) \
2: \(\mathsf{rootHashAddr.setTypeAndClear}(\mathtt{ROOT\_HASH})\) \
3: \(\mathsf{rootHashAddr.setKeyPairAddress}(\text{ADRS}.\mathtt{getKeyPairAddress}())\) \
4: \(\mathsf{cs} \leftarrow \left\lfloor \frac{(w_0 - 1) + \cdots + (w_{\mathtt{len}-1} - 1)}{2} \right\rfloor\) \
5: \((s_0, \cdots, s_{\mathtt{len}-1}) \leftarrow \rho_{\mathbf{w}}^{\mathsf{cs}}(\mathtt{Int}(\mathfrak{n}))\) \
6: \(\mathsf{skADRS} \leftarrow \text{ADRS}\) \
7: \(\mathsf{skADRS.setTypeAndClear}(\mathtt{OTS\_PRF})\) \
8: \(\mathsf{skADRS.setKeyPairAddress}(\text{ADRS}.\mathtt{getKeyPairAddress}())\) \
9: **for** for \(i\) from 0 to \(\mathtt{len} - 1\) **do** \
10: &emsp;\(\mathsf{skADRS.setChainAddress}(i)\) \
11: &emsp;\(sk \leftarrow \mathbf{PRF}(\mathbf{PK}.\mathsf{seed}, \mathbf{SK}.\mathsf{seed}, \mathsf{skADRS})\) \
12: &emsp;\(\text{ADRS}.\mathtt{setChainAddress}(i)\) \
13: &emsp;\(sig[i] \leftarrow \mathtt{chain}(sk, 0, s_i, \mathbf{PK}.\mathsf{seed}, \text{ADRS})\) \
14: **return** \(sig\)

that computes a candidate \(\mathtt{WOTS}^{\alpha}\) public key from a \(\mathtt{WOTS}^{\alpha}\) signature and corresponding message.

In addition to an \(n\)-byte message \(M\) and a \(\mathtt{len} \cdot n\)-byte signature \(\mathbf{SIG}_{\mathtt{OTS}}\), the \(\mathtt{pkFromSig}_{\mathtt{OTS}}\) function takes \(\mathbf{PK}.\mathtt{seed}\) from the \(\mathtt{CEDRUS}^{\alpha}\) public key and an address as input. The type of the address ADRS must be set to `OTS_HASH`, and the layer address, tree address, and key pair address must encode the address of the \(\mathtt{WOTS}^{\alpha}\) key that was used to sign the message.

Lines **??** and 1 of Algorithm 7 extract the counter and array of `len` \(n\)-byte hash chain nodes. Lines 6 through 8 compute the end nodes for each of the chains using the signature value as the starting point and the message value to determine the number of iterations that need to be performed to get to the end node. Finally, the computed end nodes are compressed by Line 12.

### 1.7 eXtended Merkle Signature Scheme (`XMSS`)

An `XMSS` tree in layer \(i\) has \(2^{h_i}\) leaves with each one being the public key of an inhomogeneous \(\mathtt{WOTS}^{\alpha}\) one-time signature. It allows the leaf nodes to be authenticated using a single \(n\)-byte `XMSS` public key (i.e., the root of the `XMSS` tree). An `XMSS` signature is \(\mathtt{len} \cdot n + h_i \cdot n\) bytes in length and consists of an inhomogeneous \(\mathtt{WOTS}^{\alpha}\) signature and an authentication path as illustrated in Figure 1.11. The authentication path is an array of nodes from the Merkle tree – one from each level of the tree, except for the root – that allows the verifier to compute the root of the `XMSS` tree when used in conjunction with the public key of the one-time signature.

<!-- PDF page 24 -->

**Algorithm 7** \(\mathtt{pkFromSig}_{\mathtt{OTS}}(\mathbf{SIG}_{\mathsf{OTS}}, M, \mathbf{PK}.\mathtt{seed}, \text{ADRS})\)

**Input:** OTS signature \(\mathbf{SIG}_{\mathsf{OTS}}\), message \(M\), public seed \(\mathbf{PK}.\mathtt{seed}\), and the address ADRS \
**Output:** The OTS public key derived from \(\mathbf{SIG}_{\mathsf{OTS}}\)

1: \(sig \leftarrow \mathbf{SIG}_{\mathsf{OTS}}.\mathtt{getNodeArray}()\) \
2: \(\mathsf{rootHashAddr} \leftarrow \text{ADRS}\) \
3: \(\mathsf{rootHashAddr.setTypeAndClear}(\mathtt{ROOT\_HASH})\) \
4: \(\mathsf{rootHashAddr.setKeyPairAddress}(\text{ADRS}.\mathtt{getKeyPairAddress}())\) \
5: \((s_0, \cdots, s_{\mathtt{len}-1}) \leftarrow \rho_{\mathbf{w}}^{\mathsf{cs}}(\mathtt{Int}(M))\) \
6: **for** for \(i\) from 0 to \(\mathtt{len} - 1\) **do** \
7: &emsp;\(\text{ADRS}.\mathtt{setChainAddress}(i)\) \
8: &emsp;\(tmp[i] \leftarrow \mathtt{chain}(sig[i], s_i, w - 1 - s_i, \mathbf{PK}.\mathsf{seed}, \text{ADRS})\) \
9: \(\mathsf{otspkADRS} \leftarrow \text{ADRS}\) \
10: \(\mathsf{otspkADRS.setTypeAndClear}(\mathtt{OTS\_PK})\) \
11: \(\mathsf{otspkADRS.setKeyPairAddress}(\text{ADRS}.\mathtt{getKeyPairAddress}())\) \
12: \(pk_{\mathsf{OTS}} \leftarrow \mathbf{T}_{\mathtt{len}}(\mathbf{PK}.\mathsf{seed}, \mathsf{otspkADRS}, tmp)\) \
13: **return** \(pk_{\mathsf{OTS}}\)

**Figure 1.11:** `XMSS` signature data format for the \(i\)-th layer

> **[Figure description]** A single column of 4 equally wide, equally tall boxes stacked vertically, listed top to bottom (each box contains one centred line of text):
>
> 1. "\(\mathbf{SIG}_{\mathsf{OTS}}\) (\(\mathtt{len} \cdot n\) bytes)"
> 2. "The 0-th element of \(\mathbf{AUTH}\) (\(n\) bytes)"
> 3. "\(\cdots\) \(\cdots\)"
> 4. "The \((h_i - 1)\)-th element of \(\mathbf{AUTH}\) (\(n\) bytes)"

#### 1.7.1 Generating a Merkle Hash Tree

The `xmssNode` function (Algorithm 8) computes the nodes of an `XMSS` tree. The `xmssNode` function takes as input \(\mathbf{SK}.\mathtt{seed}\) and \(\mathbf{PK}.\mathtt{seed}\) from the private key, a target node index \(i\) (the index of the node being computed), a target node height \(z\) (the height within the Merkle tree of the node being computed) and an address. The address ADRS must have the layer address and tree address set to the `XMSS` tree within which the node is being computed.

Each node in an `XMSS` tree is the root of a subtree, and Algorithm 8 computes the root of the subtree recursively. If the subtree consists of a single leaf node, then the function simply returns the value of the corresponding \(\mathtt{WOTS}^{\alpha}\) public key (Lines 2 through 4). Otherwise, the function computes the roots of the left subtree (Line 6) and right subtree (Line 7) and hashes them together (Line 11).

#### 1.7.2 Generating an `XMSS` Signature

The \(\mathtt{Sign}_{\mathtt{XMSS}}\) function (Algorithm 9) creates an `XMSS` signature on an \(n\)-byte message \(M\) by creating an authentication path (Lines 3 through 4) and signing \(M\) with the appropriate \(\mathtt{WOTS}^{\alpha}\) key (Lines 5 through 7). In addition to \(M\), \(\mathtt{Sign}_{\mathtt{XMSS}}\) takes \(\mathbf{SK}.\mathtt{seed}\) and \(\mathbf{PK}.\mathtt{seed}\) from the \(\mathtt{CEDRUS}^{\alpha}\) private key, an address, and an index as input. The address ADRS must

<!-- PDF page 25 -->

**Algorithm 8** \(\mathtt{xmssNode}(\mathbf{SK}.\mathtt{seed}, i, z, \mathbf{PK}.\mathtt{seed}, \text{ADRS})\)

**Input:** Secret \(\mathbf{SK}.\mathtt{seed}\), target node index \(i\), target node height \(z\), public seed \(\mathbf{PK}.\mathtt{seed}\), address ADRS \
**Output:** \(n\)-byte `XMSS` tree node

1: **if** \(z = 0\) **then** \
2: &emsp;\(\text{ADRS}.\mathtt{setTypeAndClear}(\mathtt{OTS\_HASH})\) \
3: &emsp;\(\text{ADRS}.\mathtt{setKeyPairAddress}(i)\) \
4: &emsp;\(node \leftarrow \mathtt{pkGen}_{\mathtt{OTS}}(\mathbf{SK}.\mathtt{seed}, \mathbf{PK}.\mathtt{seed}, \text{ADRS})\) \
5: **else** \
6: &emsp;\(lnode \leftarrow \mathtt{xmssNode}(\mathbf{SK}.\mathtt{seed}, 2i, z - 1, \mathbf{PK}.\mathtt{seed}, \text{ADRS})\) \
7: &emsp;\(rnode \leftarrow \mathtt{xmssNode}(\mathbf{SK}.\mathtt{seed}, 2i + 1, z - 1, \mathbf{PK}.\mathtt{seed}, \text{ADRS})\) \
8: &emsp;\(\text{ADRS}.\mathtt{setTypeAndClear}(\mathtt{XMSS\_TREE})\) \
9: &emsp;\(\text{ADRS}.\mathtt{setTreeHeight}(z)\) \
10: &emsp;\(\text{ADRS}.\mathtt{setTreeIndex}(i)\) \
11: &emsp;\(node \leftarrow \mathbf{H}(\mathbf{PK}.\mathtt{seed}, \text{ADRS}, lnode \parallel rnode)\) \
12: **return** \(node\)

have the layer address and tree address set to the `XMSS` key that is being used to sign the message, and the index `idx` must be the index of the \(\mathtt{WOTS}^{\alpha}\) key within the `XMSS` tree that will be used to sign the message. The authentication path consists of the sibling nodes of each node that is on the path from the \(\mathtt{WOTS}^{\alpha}\) key used to the root. In Line 3 of Algorithm 9, \(\lfloor \mathtt{idx}/2^j \rfloor\) is the on path node, and \(\lfloor \mathtt{idx}/2^j \rfloor \oplus 1\) is the authentication path node. Line 4 computes the value of the authentication path node.

**Algorithm 9** \(\mathtt{Sign}_{\mathtt{XMSS}}(M, \mathbf{SK}.\mathtt{seed}, \mathtt{idx}, \mathbf{PK}.\mathtt{seed}, \text{ADRS})\)

**Input:** \(n\)-byte message \(M\), secret seed \(\mathbf{SK}.\mathtt{seed}\), index \(\mathtt{idx}\), public seed \(\mathbf{PK}.\mathtt{seed}\), address ADRS \
**Output:** `XMSS` signature \(\sigma_{\mathtt{XMSS}}\)

1: \(i \leftarrow \text{ADRS}.\mathtt{getLayerAddress}()\) \
2: **for** \(j\) from 0 to \(h_i - 1\) **do** \
3: &emsp;\(k \leftarrow \lfloor \mathtt{idx}/2^j \rfloor \oplus 1\) \
4: &emsp;\(\mathtt{Auth}[j] \leftarrow \mathtt{xmssNode}(\mathbf{SK}.\mathtt{seed}, k, j, \mathbf{PK}.\mathtt{seed}, \text{ADRS})\) \
5: \(\text{ADRS}.\mathtt{setTypeAndClear}(\mathtt{OTS\_HASH})\) \
6: \(\text{ADRS}.\mathtt{setKeyPairAddress}(\mathtt{idx})\) \
7: \(\sigma_{\mathtt{OTS}} \leftarrow \mathtt{Sign}_{\mathtt{OTS}}(M, \mathbf{SK}.\mathtt{seed}, \mathbf{PK}.\mathtt{seed}, \text{ADRS})\) \
8: \(\sigma_{\mathtt{XMSS}} \leftarrow \sigma_{\mathtt{OTS}} \parallel \mathtt{Auth}\) \
9: **return** \(\sigma_{\mathtt{XMSS}}\)

#### 1.7.3 Computing an `XMSS` Public Key from a `XMSS` Signature

Verifying an `XMSS` signature from the \(i\)-th layer involves computing a public-key value from a message and an `XMSS` signature value. Verification succeeds if the correct public-key value is computed, which is determined by using the computed public-key value along with other

<!-- PDF page 26 -->

information to compute a candidate \(\mathbf{PK}.\mathtt{root}\) value and then comparing that value to the known value of \(\mathbf{PK}.\mathtt{root}\) from the \(\mathtt{CEDRUS}^{\alpha}\) public key. This section describes \(\mathtt{pkFromSig}_{\mathtt{XMSS}}\) (Algorithm 10), a function that computes a candidate `XMSS` public key from an `XMSS` signature and corresponding message.

In addition to an \(n\)-bytemessage \(M\) and an \((\mathtt{len} + h_i) \cdot n\)-byte signature \(\mathbf{SIG}_{\mathtt{XMSS}}\), \(\mathtt{pkFromSig}_{\mathtt{XMSS}}\) takes \(\mathbf{PK}.\mathtt{seed}\) from the \(\mathtt{CEDRUS}^{\alpha}\) public key, an address, and an index as input. The address ADRS must be set to the layer address and tree address of the `XMSS` key that was used to sign the message, and the index `idx` must be the index of the \(\mathtt{WOTS}^{\alpha}\) key within the `XMSS` tree that was used to sign the message. Algorithm 10 begins by computing the \(\mathtt{WOTS}^{\alpha}\) public key in Lines 1 through 5. The root is then computed in Lines 6 through 17. Starting with the leaf node (i.e., the \(\mathtt{WOTS}^{\alpha}\) public key), a node at each level of the tree is computed by hashing together the node computed in the previous iteration with the corresponding authentication path node. In Lines 13 and 16, \(\mathbf{AUTH}\) is interpreted as an array of \(h_i\) \(n\)-byte strings.

**Algorithm 10** \(\mathtt{pkFromSig}_{\mathtt{XMSS}}(\mathtt{idx}, \mathbf{SIG}_{\mathtt{XMSS}}, M, \mathbf{PK}.\mathtt{seed}, \text{ADRS})\)

**Input:** Index `idxLeaf`, `XMSS` signature \(\mathbf{SIG}_{\mathtt{XMSS}}\), \(n\)-byte message \(M\), public seed \(\mathbf{PK}.\mathtt{seed}\), and address ADRS \
**Output:** \(n\)-byte root value of an `XMSS` tree

1: \(\text{ADRS}.\mathtt{setTypeAndClear}(\mathtt{OTS\_HASH})\) \
2: \(\text{ADRS}.\mathtt{setKeyPairAddress}(\mathtt{idx})\) \
3: \(\mathbf{SIG} \leftarrow \mathbf{SIG}_{\mathtt{XMSS}}.\mathtt{getSig}_{\mathtt{OTS}}()\) \
4: \(\mathbf{AUTH} \leftarrow \mathbf{SIG}.\mathtt{getAuth}_{\mathtt{XMSS}}()\) \
5: \(node[0] \leftarrow \mathtt{pkFromSig}_{\mathtt{OTS}}(\mathbf{SIG}, M, \mathbf{PK}.\mathtt{seed}, \text{ADRS})\) \
6: \(\text{ADRS}.\mathtt{setTypeAndClear}(\mathtt{XMSS\_TREE})\) \
7: \(\text{ADRS}.\mathtt{setTreeIndex}(\mathtt{idx})\) \
8: \(i \leftarrow \text{ADRS}.\mathtt{getLayerAddress}()\) \
9: **for** \(k\) from 0 to \(h_i - 1\) **do** \
10: &emsp;\(\text{ADRS}.\mathtt{setTreeHeight}(k + 1)\) \
11: &emsp;**if** \(\lfloor \mathtt{idx}/2^k \rfloor\) is even **then** \
12: &emsp;&emsp;\(\text{ADRS}.\mathtt{setTreeIndex}(\text{ADRS}.\mathtt{getTreeIndex}()/2)\) \
13: &emsp;&emsp;\(node[1] \leftarrow \mathbf{H}(\mathbf{PK}.\mathtt{seed}, \text{ADRS}, node[0] \parallel \mathbf{AUTH}[k])\) \
14: &emsp;**else** \
15: &emsp;&emsp;\(\text{ADRS}.\mathtt{setTreeIndex}((\text{ADRS}.\mathtt{getTreeIndex}() - 1)/2)\) \
16: &emsp;&emsp;\(node[1] \leftarrow \mathbf{H}(\mathbf{PK}.\mathtt{seed}, \text{ADRS}, \mathbf{AUTH}[k]) \parallel node[0]\) \
17: &emsp;\(node[0] \leftarrow node[1]\) \
18: **return** \(node[0]\)

<!-- PDF page 27 -->

### 1.8 The \(\mathtt{CEDRUS}^{\alpha}\) Hypertree Signature

As described in Section 1.4, a \(\mathtt{CEDRUS}^{\alpha}\) hypertree is a tree of `XMSS` trees. The `XMSS` keys at the lowest layer are used to sign `PORS` public keys, and the `XMSS` keys at every other layer are used to sign the `XMSS` public keys at the layer below. The top layer (layer \(d - 1\)) is a single `XMSS` tree, and the public key of this `XMSS` key pair (i.e., the root of the Merkle tree) is the public key of the hypertree (\(\mathbf{PK}.\mathtt{root}\)). The lowest layer has \(2^{h - h_0}\) `XMSS` trees, providing \(2^h\) \(\mathtt{WOTS}^{\alpha}\) keys to sign `PORS` keys.

#### 1.8.1 Hypertree Signature Generation

A \(\mathtt{CEDRUS}^{\alpha}\) hypertree signature is \((d \cdot \mathtt{len} + h) \cdot n\) bytes in length and consists of a sequence of \(d\) `XMSS` signatures, starting with a signature generated using an `XMSS` key at the lowest layer and ending with a signature generated using the `XMSS` key at the top layer (see Figure 1.12). In addition to the \(n\)-byte message \(M\), the \(\mathtt{sign}_{\mathtt{HT}}\) function given by Algorithm 11 takes as input \(\mathbf{SK}.\mathtt{seed}\) and \(\mathbf{PK}.\mathtt{seed}\) from the \(\mathtt{CEDRUS}^{\alpha}\) private key, the index `idxTree` of the `XMSS` tree at the lowest layer that will sign the message, and the index `idxLeaf` of the \(\mathtt{WOTS}^{\alpha}\) key within the `XMSS` tree that will sign the message .

**Figure 1.12:** Hypertree signature data format

> **[Figure description]** A single column of 4 equally wide, equally tall boxes stacked vertically, listed top to bottom (each box contains one centred line of text):
>
> 1. "\(\mathbf{SIG}_{\mathtt{XMSS}}\) for layer 0 (\((h_0 + \mathtt{len}) \cdot n\) bytes)"
> 2. "\(\mathbf{SIG}_{\mathtt{XMSS}}\) for layer 1 (\((h_1 + \mathtt{len}) \cdot n\) bytes)"
> 3. "\(\cdots\) \(\cdots\)"
> 4. "\(\mathbf{SIG}_{\mathtt{XMSS}}\) for layer \(d - 1\) (\((h_{d-1} + \mathtt{len}) \cdot n\) bytes)"

Algorithm 11 begins in Lines 1 through 3 by signing \(M\) with the specified `XMSS` key using the \(\mathtt{WOTS}^{\alpha}\) key within that `XMSS` key specified by `idxLeaf`. The `XMSS` public key is obtained (Line 5 or 14) for each successive layer and signed by the appropriate key at the next higher level (Lines 7 through 11).

#### 1.8.2 Hypertree Signature Verification

Hypertree signature verification works by making \(d\) calls to \(\mathtt{pkFromSig}_{\mathtt{XMSS}}\) (Algorithm 10) and comparing the result to the public key of the hypertree. In addition to the \(n\)-byte message \(M\) and the \((d \cdot \mathtt{len} + h) \cdot n\)-byte signature \(\mathbf{SIG}_{\mathtt{HT}}\), \(\mathtt{verify}_{\mathtt{HT}}\) (Algorithm 12) takes as input \(\mathbf{PK}.\mathtt{seed}\) and \(\mathbf{PK}.\mathtt{root}\) from the \(\mathtt{CEDRUS}^{\alpha}\) public key, the index `idxTree` of the `XMSS` tree at the lowest layer that signed the message, and the index `idxLeaf` of the \(\mathtt{WOTS}^{\alpha}\) key within the `XMSS` tree that signed the message. At each layer, either the message \(M\) or the computed public key of the `XMSS` key at the lower layer is provided along with the appropriate `XMSS` signature to \(\mathtt{pkFromSig}_{\mathtt{XMSS}}\) in order to obtain the layer's computed `XMSS` public key. If the computed `XMSS` public key of the top layer tree is the same as the known hypertree public key, \(\mathbf{PK}.\mathtt{root}\), then verification succeeds.

### 1.9 The `FORC` Few-time Signature

`FORC` is a few-time signature scheme that is used to sign the digests of the actual messages. Unlike one-time signatures, for which forgeries become feasible if a key is used twice, the

<!-- PDF page 28 -->

**Algorithm 11:** \(\mathtt{sign}_{\mathtt{HT}}(M, \mathbf{SK}.\mathtt{seed}, \mathbf{PK}.\mathtt{seed}, \mathtt{idxTree}, \mathtt{idxLeaf})\)

**Input:** Message \(M \in \mathbb{F}_2^n\), private seed \(\mathbf{SK}.\mathtt{seed}\), public seed \(\mathbf{PK}.\mathtt{seed}\), `XMSS` tree index \(\mathtt{idxTree}\), leaf index \(\mathtt{idxLeaf}\) \
**Output:** Hypertree signature \(\sigma_{\mathtt{HT}}\) \
1: \(\mathrm{ADRS} \leftarrow \mathtt{toByte}(0, 32)\) \
2: \(\mathrm{ADRS}.\mathtt{setTreeAddress}(\mathtt{idxTree})\) \
3: \(\sigma_{\mathtt{XMSS}} \leftarrow \mathtt{sign}_{\mathtt{XMSS}}(M, \mathbf{SK}.\mathtt{seed}, \mathtt{idxLeaf}, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS})\) \
4: \(\sigma_{\mathtt{HT}} \leftarrow \sigma_{\mathtt{XMSS}}\) \
5: \(root \leftarrow \mathtt{pkFromSig}_{\mathtt{XMSS}}(\mathtt{idxLeaf}, \sigma_{\mathtt{XMSS}}, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS})\) \
6: **for** \(j\) from 1 to \(d - 1\) **do** \
7: &emsp;\(\mathtt{idxLeaf} \leftarrow \mathtt{idxTree} \bmod 2^{h_j}\) \
8: &emsp;\(\mathtt{idxTree} \leftarrow \mathtt{idxTree} \gg h_j\) \
9: &emsp;\(\mathrm{ADRS}.\mathtt{setLayerAddress}(j)\) \
10: &emsp;\(\mathrm{ADRS}.\mathtt{setTreeAddress}(\mathtt{idxTree})\) \
11: &emsp;\(\sigma_{\mathtt{XMSS}} \leftarrow \mathtt{Sign}_{\mathtt{XMSS}}(root, \mathbf{SK}.\mathtt{seed}, \mathtt{idxLeaf}, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS})\) \
12: &emsp;\(\sigma_{\mathtt{HT}} \leftarrow \sigma_{\mathtt{HT}} \parallel \sigma_{\mathtt{XMSS}}\) \
13: &emsp;**if** \(j < d - 1\) **then** \
14: &emsp;&emsp;\(root \leftarrow \mathtt{pkFromSig}_{\mathtt{XMSS}}(\mathtt{idxLeaf}, \sigma_{\mathtt{XMSS}}, root, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS})\) \
15: **return** \(\sigma_{\mathtt{HT}}\)

**Algorithm 12:** \(\mathtt{verify}_{\mathtt{HT}}(M, \mathbf{SIG}_{\mathtt{HT}}, \mathbf{PK}.\mathtt{seed}, \mathtt{idxTree}, \mathtt{idxLeaf}, \mathbf{PK}.\mathtt{root})\)

**Input:** Message \(M \in \mathbb{F}_2^n\), signature \(\mathbf{SIG}_{\mathtt{HT}}\), public seed \(\mathbf{PK}.\mathtt{seed}\), `XMSS` tree index \(\mathtt{idxTree}\), leaf index \(\mathtt{idxLeaf}\), public key \(\mathbf{PK}.\mathtt{root}\) \
**Output:** Boolean \
1: \(\mathrm{ADRS} \leftarrow \mathtt{toByte}(0, 32)\) \
2: \(\mathrm{ADRS}.\mathtt{setTreeAddress}(\mathtt{idxTree})\) \
3: \(\mathbf{SIG}_{\mathtt{tmp}} \leftarrow \mathbf{SIG}_{\mathtt{HT}}.\mathtt{getXMSSSignature}(0)\) \
4: \(node \leftarrow \mathtt{pkFromSig}_{\mathtt{XMSS}}(\mathtt{idxLeaf}, \mathbf{SIG}_{\mathtt{tmp}}, M, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS})\) \
5: **for** \(j\) from 1 to \(d - 1\) **do** \
6: &emsp;\(\mathtt{idxLeaf} \leftarrow \mathtt{idxTree} \bmod 2^{h_j}\) \
7: &emsp;\(\mathtt{idxTree} \leftarrow \mathtt{idxTree} \gg h_j\) \
8: &emsp;\(\mathrm{ADRS}.\mathtt{setLayerAddress}(j)\) \
9: &emsp;\(\mathrm{ADRS}.\mathtt{setTreeAddress}(\mathtt{idxTree})\) \
10: &emsp;\(\mathbf{SIG}_{\mathtt{tmp}} \leftarrow \mathbf{SIG}_{\mathtt{HT}}.\mathtt{getXMSSSignature}(j)\) \
11: &emsp;\(node \leftarrow \mathtt{pkFromSig}_{\mathtt{XMSS}}(\mathtt{idxLeaf}, \mathbf{SIG}_{\mathtt{tmp}}, node, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS})\) \
12: **if** \(node = \mathbf{PK}.\mathtt{root}\) **then** \
13: &emsp;**return** true \
14: **else** \
15: &emsp;**return** false

security of a `FORC` key degrades gradually as the number of signatures increases. `FORC` uses three parameters: \(k\), \(a\) and \(w'\). A `FORC` private key consists of \(k\) sets of \(t = 2^a\) \(n\)-byte

<!-- PDF page 29 -->

strings, all of which are pseudorandomly generated from the seed \(\mathbf{SK}.\mathtt{seed}\). Each private key string is used as the first node of a hash chain of length \(w'\), and the last node of the chain are used as the leave of the corresponding Merkle tree. The roots of the \(k\) trees are hashed together to form the `FORC` public key. A signature on the message digest consists of \(k\) selected hash-chain nodes, along with the authentication paths for the corresponding leaves (see Figure 1.13).

**Figure 1.13:** `FORC` signature data format

> **[Figure description]** A single column of 5 equally wide, equally tall boxes stacked vertically, listed top to bottom (each box contains one centred line of text):
>
> 1. "Private key element for tree \(0\) (\(n\) bytes)"
> 2. "\(\mathbf{AUTH}\) for tree \(0\) (\(a \cdot n\) bytes)"
> 3. "\(\cdots\ \cdots\)"
> 4. "Private key element for tree \(k - 1\) (\(n\) bytes)"
> 5. "\(\mathbf{AUTH}\) for tree \(0\) (\(a \cdot n\) bytes)" (printed as "tree 0" here, as in the PDF)

#### 1.9.1 Generating `FORC` Secret Values

The skGenFORC function (Algorithm 13) generates the \(n\)-byte strings of the `FORC` private key. The function takes \(\mathbf{SK}.\mathtt{seed}\) and \(\mathbf{PK}.\mathtt{seed}\) from the \(\mathtt{CEDRUS}^{\alpha}\) private key, an address, and an index as input. The type in the address ADRS must be set to `FTS_PRF`, and the tree address and key pair address must be set to the index of the inhomogeneous \(\mathtt{WOTS}^{\alpha}\) key within the `XMSS` tree that signs the `FORC` key. The hash address must be set to zero. The chain address `idx` is the index of the `FORC` secret value, or equivalently the index of the hash chain whose first node is being generated.

**Algorithm 13:** \(\mathsf{skGenFORC}(\mathbf{SK}.\mathtt{seed}, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS}, \mathtt{idx})\)

**Input:** Secret seed \(\mathbf{SK}.\mathtt{seed}\), public seed \(\mathbf{PK}.\mathtt{seed}\), address \(\mathrm{ADRS}\), chain index \(\mathtt{idx}\) \
**Output:** \(n\)-byte `FORC` private key value \
1: \(\mathtt{skADRS} \leftarrow \mathrm{ADRS}\) \
2: \(\mathtt{skADRS}.\mathtt{setTypeAndClear}(\mathtt{FTS\_PRF})\) \
3: \(\mathtt{skADRS}.\mathtt{setKeyPairAddress}(\mathrm{ADRS}.\mathtt{getKeyPairAddress}())\) \
4: \(\mathtt{skADRS}.\mathtt{setChainAddress}(\mathtt{idx})\) \
5: \(\mathtt{skADRS}.\mathtt{setHashAddress}(0)\) \
6: **return** \(\mathbf{PRF}(\mathbf{PK}.\mathtt{seed}, \mathbf{SK}.\mathtt{seed}, \mathtt{skADRS})\)

#### 1.9.2 Computing the Nodes of a `FORC` Tree

The chainFORC function (Algorithm 14) computes a node in a `FORC` hash chain. The function takes an \(n\)-byte chain node, the index of this node in the chain, the number of hash steps to compute, \(\mathbf{PK}.\mathtt{seed}\), and an address as input. The type in the address ADRS must be set to `FTS_CHAIN`, and the chain address must be set to the index of the chain being computed.

The nodeFORC function (Algorithm 15) computes the nodes of a `FORC` tree. It is the same as `xmssNode`, except that the leaf nodes are the last nodes of the `FORC` hash chains instead

<!-- PDF page 30 -->

**Algorithm 14:** \(\mathsf{chainFORC}(\mathfrak{n}, i, s, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS})\)

**Input:** \(n\)-byte chain node \(\mathfrak{n}\), start index \(i\), number of steps \(s\), public seed \(\mathbf{PK}.\mathtt{seed}\), address \(\mathrm{ADRS}\) \
**Output:** An \(n\)-byte node of the `FORC` hash chain \
1: \(\mathsf{tmp} \leftarrow \mathfrak{n}\) \
2: **for** \(j\) from \(i + 1\) to \(i + s\) **do** \
3: &emsp;\(\mathrm{ADRS}.\mathtt{setHashAddress}(j)\) \
4: &emsp;\(\mathsf{tmp} \leftarrow \mathbf{F}(\mathbf{PK}.\mathtt{seed}, \mathrm{ADRS}, \mathsf{tmp})\) \
5: **return** \(\mathsf{tmp}\)

of inhomogeneous \(\mathtt{WOTS}^{\alpha}\) public keys. The nodeFORC function takes as input \(\mathbf{SK}.\mathtt{seed}\) and \(\mathbf{PK}.\mathtt{seed}\) from the \(\mathtt{CEDRUS}^{\alpha}\) private key, a target node index \(i\) (the index of the node being computed), a target node height \(z\) (the height within the `FORC` tree of the node being computed), and an address. The address ADRS must have the layer address set to zero (since the `XMSS` tree that signs a `FORC` key is always at layer 0), the tree address set to the `XMSS` tree that signs the `FORC` key, the type set to `FTS_TREE`, and the key pair address set to the index of the inhomogeneous \(\mathtt{WOTS}^{\alpha}\) key within the `XMSS` tree that signs the `FORC` key. The target node height and index must satisfy \(z \le a\) and \(i < k \cdot 2^{a-z}\).

Each node in the `FORC` tree is the root of a subtree, and Algorithm 15 computes the root of a subtree recursively. If the subtree consists of a single leaf node, then the function generates the first node of the corresponding hash chain and computes the last node of this chain (Lines 1 through 7). Otherwise, the function computes the roots of the left subtree (Line 12) and right subtree (Line 13) and hashes them together (Line 16).

#### 1.9.3 Generating a `FORC` Signature

The signFORC function (Algorithm 17) signs a \(k \cdot (a + \log_2 w')\)-bit message digest \(\mathsf{md}\). In addition to the message digest, signFORC takes \(\mathbf{SK}.\mathtt{seed}\) and \(\mathbf{PK}.\mathtt{seed}\) from the \(\mathtt{CEDRUS}^{\alpha}\) private key and an address as input. The address ADRS must have the layer address set to zero (since the `XMSS` tree that signs a `FORC` key is always at layer 0), the tree address set to the `XMSS` tree that signs the `FORC` key, the type set to `FTS_TREE`, and the key pair address set to the index of the inhomogeneous \(\mathtt{WOTS}^{\alpha}\) key within the `XMSS` tree that signs the `FORC` key.

The signFORC function splits \(\mathsf{md}\) into \(k\) \(a\)-bit strings and \(k\) \(\log_2 w'\)-bit strings (Line 2). The \(a\)-bit strings are interpreted as integers between 0 and \(t - 1\) and select one hash chain from each of the \(k\) sets. The \(\log_2 w'\)-bit strings are interpreted as integers between 0 and \(w' - 1\) and select one node on each selected hash chain. This parsing is computed by msgToIndices (Algorithm 16). In Algorithm 16, \(\mathsf{md}[\mathtt{offset}]\) denotes the \(\mathtt{offset}\)-th bit of \(\mathsf{md}\). For each selected hash-chain node, an authentication path for the corresponding leaf is computed and added to the signature (Lines 11 through 14).

#### 1.9.4 Computing a `FORC` Public Key from a Signature

This section describes pkFromSigFORC (Algorithm 18), a function that computes a candidate `FORC` public key from a `FORC` signature and corresponding message digest. In addition to a message digest \(\mathsf{md}\) and a \(k \cdot (a + 1) \cdot n\)-byte signature \(\mathbf{SIG}_{\mathtt{FORC}}\), pkFromSigFORC takes

<!-- PDF page 31 -->

**Algorithm 15:** \(\mathsf{nodeFORC}(\mathbf{SK}.\mathtt{seed}, i, z, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS})\)

**Input:** Secret seed \(\mathbf{SK}.\mathtt{seed}\), target node index \(i\), target node height \(z\), public seed \(\mathbf{PK}.\mathtt{seed}\), address \(\mathrm{ADRS}\) \
**Output:** An \(n\)-byte `FORC` tree node \
1: **if** \(z = 0\) **then** \
2: &emsp;\(sk \leftarrow \mathsf{skGenFORC}(\mathbf{SK}.\mathtt{seed}, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS}, i)\) \
3: &emsp;\(\mathsf{chainADRS} \leftarrow \mathrm{ADRS}\) \
4: &emsp;\(\mathsf{chainADRS}.\mathtt{setTypeAndClear}(\mathtt{FTS\_CHAIN})\) \
5: &emsp;\(\mathsf{chainADRS}.\mathtt{setKeyPairAddress}(\mathrm{ADRS}.\mathtt{getKeyPairAddress}())\) \
6: &emsp;\(\mathsf{chainADRS}.\mathtt{setChainAddress}(i)\) \
7: &emsp;\(node \leftarrow \mathsf{chainFORC}(sk, 0, w', \mathbf{PK}.\mathtt{seed}, \mathsf{chainADRS})\) \
8: **else** \
9: &emsp;\(\mathsf{treeADRS} \leftarrow \mathrm{ADRS}\) \
10: &emsp;\(\mathsf{treeADRS}.\mathtt{setTypeAndClear}(\mathtt{FTS\_TREE})\) \
11: &emsp;\(\mathsf{treeADRS}.\mathtt{setKeyPairAddress}(\mathrm{ADRS}.\mathtt{getKeyPairAddress}())\) \
12: &emsp;\(lnode \leftarrow \mathsf{nodeFORC}(\mathbf{SK}.\mathtt{seed}, 2i, z - 1, \mathbf{PK}.\mathtt{seed}, \mathsf{treeADRS})\) \
13: &emsp;\(rnode \leftarrow \mathsf{nodeFORC}(\mathbf{SK}.\mathtt{seed}, 2i + 1, z - 1, \mathbf{PK}.\mathtt{seed}, \mathsf{treeADRS})\) \
14: &emsp;\(\mathsf{treeADRS}.\mathtt{setTreeHeight}(z)\) \
15: &emsp;\(\mathsf{treeADRS}.\mathtt{setTreeIndex}(i)\) \
16: &emsp;\(node \leftarrow \mathbf{H}(\mathbf{PK}.\mathtt{seed}, \mathsf{treeADRS}, lnode \parallel rnode)\) \
17: **return** \(node\)

**Algorithm 16:** \(\mathsf{msgToIndices}(\mathsf{md}, a, \ell, k)\)

**Input:** Message digest \(\mathsf{md}\), tree height \(a\), chain-index length \(\ell\), number of trees \(k\) \
**Output:** Tree indices \(indices\) and chain indices \(lengths\) \
1: \(\mathtt{offset} \leftarrow 0\) \
2: **for** \(i\) from 0 to \(k - 1\) **do** \
3: &emsp;\(indices[i] \leftarrow 0\) \
4: &emsp;\(lengths[i] \leftarrow 0\) \
5: &emsp;**for** \(j\) from 0 to \(a - 1\) **do** \
6: &emsp;&emsp;\(indices[i] \leftarrow indices[i] + \mathsf{md}[\mathtt{offset}] \cdot 2^j\) \
7: &emsp;&emsp;\(\mathtt{offset} \leftarrow \mathtt{offset} + 1\) \
8: &emsp;**for** \(j\) from 0 to \(\ell - 1\) **do** \
9: &emsp;&emsp;\(lengths[i] \leftarrow lengths[i] + \mathsf{md}[\mathtt{offset}] \cdot 2^j\) \
10: &emsp;&emsp;\(\mathtt{offset} \leftarrow \mathtt{offset} + 1\) \
11: **return** \((indices, lengths)\)

\(\mathbf{PK}.\mathtt{seed}\) from the \(\mathtt{CEDRUS}^{\alpha}\) public key and an address as input. The address ADRS must have the layer address set to zero (since the `XMSS` tree that signs a `FORC` key is always at layer 0), the tree address set to the `XMSS` tree that signs the `FORC` key, the type set to `FTS_TREE`, and the key pair address set to the index of the \(\mathtt{WOTS}^{\alpha}\) key within the `XMSS` tree that signs the `FORC` key.

The pkFromSigFORC function begins by computing the roots of each of the \(k\) Merkle trees

<!-- PDF page 32 -->

**Algorithm 17:** \(\mathsf{signFORC}(\mathsf{md}, \mathbf{SK}.\mathtt{seed}, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS})\)

**Input:** Message digest \(\mathsf{md}\), secret seed \(\mathbf{SK}.\mathtt{seed}\), public seed \(\mathbf{PK}.\mathtt{seed}\), address \(\mathrm{ADRS}\) \
**Output:** `FORC` signature \(\sigma_{\mathtt{FORC}}\) \
1: \(\sigma_{\mathtt{FORC}} \leftarrow \emptyset\) \
2: \((indices, lengths) \leftarrow \mathsf{msgToIndices}(\mathsf{md}, a, \log_2 w', k)\) \
3: **for** \(i\) from 0 to \(k - 1\) **do** \
4: &emsp;\(\mathtt{idx} \leftarrow i \cdot 2^a + indices[i]\) \
5: &emsp;\(sk \leftarrow \mathsf{skGenFORC}(\mathbf{SK}.\mathtt{seed}, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS}, \mathtt{idx})\) \
6: &emsp;\(\mathsf{chainADRS} \leftarrow \mathrm{ADRS}\) \
7: &emsp;\(\mathsf{chainADRS}.\mathtt{setTypeAndClear}(\mathtt{FTS\_CHAIN})\) \
8: &emsp;\(\mathsf{chainADRS}.\mathtt{setKeyPairAddress}(\mathrm{ADRS}.\mathtt{getKeyPairAddress}())\) \
9: &emsp;\(\mathsf{chainADRS}.\mathtt{setChainAddress}(\mathtt{idx})\) \
10: &emsp;\(\sigma_{\mathtt{FORC}} \leftarrow \sigma_{\mathtt{FORC}} \parallel \mathsf{chainFORC}(sk, 0, lengths[i], \mathbf{PK}.\mathtt{seed}, \mathsf{chainADRS})\) \
11: &emsp;**for** \(j\) from 0 to \(a - 1\) **do** \
12: &emsp;&emsp;\(s \leftarrow \lfloor indices[i]/2^j \rfloor \oplus 1\) \
13: &emsp;&emsp;\(\mathtt{Auth}[j] \leftarrow \mathsf{nodeFORC}(\mathbf{SK}.\mathtt{seed}, i \cdot 2^{a-j} + s, j, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS})\) \
14: &emsp;\(\sigma_{\mathtt{FORC}} \leftarrow \sigma_{\mathtt{FORC}} \parallel \mathtt{Auth}\) \
15: **return** \(\sigma_{\mathtt{FORC}}\)

(Lines 2 through 22). As in signFORC, the message digest is split into \(k\) \(a\)-bit strings and \(k\) \(\log_2 w'\)-bit strings (Line 1). The \(a\)-bit strings determine the locations in the Merkle trees, and the \(\log_2 w'\)-bit strings determine the locations on the corresponding hash chains. The chain nodes from the signature are advanced to the last of their chains (Line 11), and these leaf nodes are used along with the corresponding authentication paths from the signature to compute the Merkle tree roots (Lines 12 through 22). Once all of the Merkle tree roots have been computed, they are hashed together to compute the `FORC` public key (Lines 23 through 26).

### 1.10 The \(\mathtt{CEDRUS}^{\alpha}\) Signature Scheme

The \(\mathtt{CEDRUS}^{\alpha}\) private key contains a secret seed value and a secret PRF key. The public key consists of a key identifier \(\mathbf{PK}.\mathtt{seed}\) and the root of the hypertree. The parameters for \(\mathtt{CEDRUS}^{\alpha}\) are those specified previously for \(\mathtt{WOTS}^{\alpha}\), `XMSS`, the \(\mathtt{CEDRUS}^{\alpha}\) hypertree, and `FORS`. \(\mathtt{CEDRUS}^{\alpha}\) uses one additional parameter \(m\), which is the length in bytes of the message digest. It is computed as

\[
m = \left\lceil \frac{k \cdot (a + \log_2 w')}{8} \right\rceil + \left\lceil \frac{h - h_0}{8} \right\rceil + \left\lceil \frac{h_0}{8} \right\rceil .
\]

#### 1.10.1 \(\mathtt{CEDRUS}^{\alpha}\) Key Generation

\(\mathtt{CEDRUS}^{\alpha}\) public keys contain two elements. The first is an \(n\)-byte public seed \(\mathbf{PK}.\mathtt{seed}\), which is used in many hash function calls to provide domain separation between different \(\mathtt{CEDRUS}^{\alpha}\) key pairs. The second value is the hypertree public key \(\mathbf{PK}.\mathtt{root}\) (i.e., the root of the top layer `XMSS` tree). \(\mathbf{PK}.\mathtt{seed}\) shall be generated by a random bit generator supporting

<!-- PDF page 33 -->

**Algorithm 18:** \(\mathsf{pkFromSigFORC}(\sigma_{\mathtt{FORC}}, \mathsf{md}, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS})\)

**Input:** `FORC` signature \(\sigma_{\mathtt{FORC}}\), message digest \(\mathsf{md}\), public seed \(\mathbf{PK}.\mathtt{seed}\), address \(\mathrm{ADRS}\) \
**Output:** `FORC` public key \(pk_{\mathtt{FORC}}\) \
1: \((indices, lengths) \leftarrow \mathsf{msgToIndices}(\mathsf{md}, a, \log_2 w', k)\) \
2: **for** \(i\) from 0 to \(k - 1\) **do** \
3: &emsp;\(\mathtt{idx} \leftarrow i \cdot 2^a + indices[i]\) \
4: &emsp;\(\mathtt{sigNode} \leftarrow \sigma_{\mathtt{FORC}}.\mathtt{getNode}(i)\) \
5: &emsp;\(\mathrm{ADRS}.\mathtt{setTreeHeight}(0)\) \
6: &emsp;\(\mathrm{ADRS}.\mathtt{setTreeIndex}(\mathtt{idx})\) \
7: &emsp;\(\mathsf{chainADRS} \leftarrow \mathrm{ADRS}\) \
8: &emsp;\(\mathsf{chainADRS}.\mathtt{setTypeAndClear}(\mathtt{FTS\_CHAIN})\) \
9: &emsp;\(\mathsf{chainADRS}.\mathtt{setKeyPairAddress}(\mathrm{ADRS}.\mathtt{getKeyPairAddress}())\) \
10: &emsp;\(\mathsf{chainADRS}.\mathtt{setChainAddress}(\mathtt{idx})\) \
11: &emsp;\(node[0] \leftarrow \mathsf{chainFORC}(\mathtt{sigNode}, lengths[i], w' - lengths[i], \mathbf{PK}.\mathtt{seed}, \mathsf{chainADRS})\) \
12: &emsp;\(\mathtt{Auth} \leftarrow \sigma_{\mathtt{FORC}}.\mathtt{getAuth}(i)\) \
13: &emsp;**for** \(j\) from 0 to \(a - 1\) **do** \
14: &emsp;&emsp;\(\mathrm{ADRS}.\mathtt{setTreeHeight}(j + 1)\) \
15: &emsp;&emsp;**if** \(\lfloor indices[i]/2^j \rfloor \bmod 2 = 0\) **then** \
16: &emsp;&emsp;&emsp;\(\mathrm{ADRS}.\mathtt{setTreeIndex}(\mathrm{ADRS}.\mathtt{getTreeIndex}()/2)\) \
17: &emsp;&emsp;&emsp;\(node[1] \leftarrow \mathbf{H}(\mathbf{PK}.\mathtt{seed}, \mathrm{ADRS}, node[0] \parallel \mathtt{Auth}[j])\) \
18: &emsp;&emsp;**else** \
19: &emsp;&emsp;&emsp;\(\mathrm{ADRS}.\mathtt{setTreeIndex}((\mathrm{ADRS}.\mathtt{getTreeIndex}() - 1)/2)\) \
20: &emsp;&emsp;&emsp;\(node[1] \leftarrow \mathbf{H}(\mathbf{PK}.\mathtt{seed}, \mathrm{ADRS}, \mathtt{Auth}[j] \parallel node[0])\) \
21: &emsp;&emsp;\(node[0] \leftarrow node[1]\) \
22: &emsp;\(root[i] \leftarrow node[0]\) \
23: \(\mathsf{forspkADRS} \leftarrow \mathrm{ADRS}\) \
24: \(\mathsf{forspkADRS}.\mathtt{setTypeAndClear}(\mathtt{FTS\_ROOT})\) \
25: \(\mathsf{forspkADRS}.\mathtt{setKeyPairAddress}(\mathrm{ADRS}.\mathtt{getKeyPairAddress}())\) \
26: \(pk_{\mathtt{FORC}} \leftarrow \mathbf{T}_k(\mathbf{PK}.\mathtt{seed}, \mathsf{forspkADRS}, root)\) \
27: **return** \(pk_{\mathtt{FORC}}\)

at least \(8n\) bits of security strength. The \(\mathtt{CEDRUS}^{\alpha}\) private key contains two random, secret \(n\)-byte values, including \(\mathbf{SK}.\mathtt{seed}\) and \(\mathbf{SK}.\mathtt{prf}\). \(\mathbf{SK}.\mathtt{seed}\) is used to generate all of the OTS and FTS key elements. \(\mathbf{SK}.\mathtt{prf}\) is used to generate a randomization value for the randomized hashing of the message in \(\mathtt{CEDRUS}^{\alpha}\). The private key also includes a copy of the public key. Both \(\mathbf{SK}.\mathtt{seed}\) and \(\mathbf{SK}.\mathtt{prf}\) shall be generated by a random bit generator supporting at least \(8n\) bits of security strength. Algorithm 19 generates a \(\mathtt{CEDRUS}^{\alpha}\) key pair. Lines 1 through 3 compute the root of the top layer `XMSS` tree. Line 4 bundles the three inputs and the computed \(\mathbf{PK}.\mathtt{root}\) into the private and public keys.

<!-- PDF page 34 -->

**Algorithm 19:** \(\mathtt{keyGen}_{\mathtt{SLH}}(\mathbf{SK}.\mathtt{seed}, \mathbf{SK}.\mathtt{prf}, \mathbf{PK}.\mathtt{seed})\)

**Input:** None \
**Input:** Secret seed \(\mathbf{SK}.\mathtt{seed}\), PRF key \(\mathbf{SK}.\mathtt{prf}\), public seed \(\mathbf{PK}.\mathtt{seed}\) \
**Output:** \(\mathtt{CEDRUS}^{\alpha}\) key pair \((\mathbf{SK}, \mathbf{PK})\) \
1: \(\mathrm{ADRS} \leftarrow \mathtt{toByte}(0, 32)\) \
2: \(\mathrm{ADRS}.\mathtt{setLayerAddress}(d - 1)\) \
3: \(\mathbf{PK}.\mathtt{root} \leftarrow \mathtt{xmssNode}(\mathbf{SK}.\mathtt{seed}, 0, h_{d-1}, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS})\) \
4: **return** \(((\mathbf{SK}.\mathtt{seed}, \mathbf{SK}.\mathtt{prf}, \mathbf{PK}.\mathtt{seed}, \mathbf{PK}.\mathtt{root}), (\mathbf{PK}.\mathtt{seed}, \mathbf{PK}.\mathtt{root}))\)

**Figure 1.14:** \(\mathtt{CEDRUS}^{\alpha}\) signature data format

> **[Figure description]** A single-column stack of three boxes, top to bottom: "\(\mathbf{R}\) (\(n\) bytes)"; "\(\mathbf{SIG}_{\mathtt{FORS+C}}\) (\(4 + k \cdot (a + 1) \cdot n\) bytes)"; "\(\mathbf{SIG}_{\mathtt{HT}}\) (\(4 \cdot d + (h + d \cdot \mathtt{len}) \cdot n\) bytes)".

#### 1.10.2 \(\mathtt{CEDRUS}^{\alpha}\) Signature Generation

A \(\mathtt{CEDRUS}^{\alpha}\) signature consists of an \(n\)-byte randomization string, a `FORS` signature, and a hypertree signature. Generating a \(\mathtt{CEDRUS}^{\alpha}\) signature (Algorithm 20) begins by creating an \(m\)-byte message digest (Lines 2 through 4). A PRF is used to create a message randomizer (Line 3), and it is hashed along with the message to create the digest (Line 4). Bits are then extracted from the message digest to be signed by the `FORS` key (Line 5), to select an `XMSS` tree (Lines 6 and 8), and to select a \(\mathtt{WOTS}^{\alpha}\) key and corresponding `FORS` key within that `XMSS` tree (Lines 7 and 9). Next, the `FORS` signature is computed (Lines 10 through 13), and the corresponding `FORS` public key is obtained (Line 14). Finally, the `FORS` public key is signed (Line 15).

The message randomizer may be set in either a non-deterministic or deterministic way, depending on whether `addrnd` is provided as an input. For the “hedged” variant, `addrnd` is provided as an input, and `optRand` is set to `addrnd`. The hedged variant is the default and should be used on platforms where side-channel attacks are a concern. When using the hedged version, `addrnd` shall be an \(n\)-byte random value. While `addrnd` should ideally be generated by an random bit generator. For the deterministic variant, `addrnd` is not provided as an input, and `optRand` is set to \(\mathbf{PK}.\mathtt{seed}\), which results in signing being deterministic (i.e., signing the same message twice will result in the same signature). The deterministic variant is available for platforms where a random bit generator is not available.

#### 1.10.3 Signature Verification

As with signature generation, \(\mathtt{CEDRUS}^{\alpha}\) signature verification (Algorithm 21) begins by computing a message digest (Line 7) and then extracting md (Line 8), `idxTree` (Lines 9 and 11), and `idxLeaf` (Lines 10 and 12) from the digest. A candidate `FORS` public key is then computed (Line 16), and the signature on the `FORS` key is verified (Line 17). If this signature verification succeeds, then the correct `FORS` public key was computed, and the signature \(\mathbf{SIG}\) on message msg is valid.

<!-- PDF page 35 -->

**Algorithm 20:** \(\mathtt{signInternal}_{\mathtt{SLH}}(\mathsf{msg}, \mathbf{SK}, \mathtt{addrnd})\)

**Input:** Message \(\mathsf{msg}\), secret key \(\mathbf{SK} = (\mathbf{SK}.\mathtt{seed}, \mathbf{SK}.\mathtt{prf}, \mathbf{PK}.\mathtt{seed}, \mathbf{PK}.\mathtt{root})\), and an \(n\)-byte random number \(\mathtt{addrnd}\) (optional) \
**Output:** `SLH-DSA` signature \(\sigma\) \
1: \(\mathrm{ADRS} \leftarrow \mathtt{toByte}(0, 32)\) \
2: \(\mathtt{optRand} \leftarrow \mathtt{addrnd}\) \
3: \(\mathbf{R} \leftarrow \mathbf{PRF}_{\mathtt{MSG}}(\mathbf{SK}.\mathtt{prf}, \mathtt{optRand}, \mathsf{msg})\) \
4: \(\mathtt{digest} \leftarrow \mathbf{H}_{\mathtt{MSG}}(\mathbf{R}, \mathbf{PK}.\mathtt{seed}, \mathbf{PK}.\mathtt{root}, \mathsf{msg})\) \
5: \(\mathsf{md} \leftarrow \mathtt{digest}\left[0 : \left\lceil \frac{k \cdot (a + \log_2 w')}{8} \right\rceil\right]\) \
6: \(\mathtt{idxTree} \leftarrow \mathtt{digest}\left[\left\lceil \frac{k \cdot (a + \log_2 w')}{8} \right\rceil : \left\lceil \frac{k \cdot (a + \log_2 w')}{8} \right\rceil + \left\lceil \frac{h - h_0}{8} \right\rceil\right]\) \
7: \(\mathtt{idxLeaf} \leftarrow \mathtt{digest}\left[\left\lceil \frac{k \cdot (a + \log_2 w')}{8} \right\rceil + \left\lceil \frac{h - h_0}{8} \right\rceil : \left\lceil \frac{k \cdot (a + \log_2 w')}{8} \right\rceil + \left\lceil \frac{h - h_0}{8} \right\rceil + \left\lceil \frac{h_0}{8} \right\rceil\right]\) \
8: \(\mathtt{idxTree} \leftarrow \mathtt{toInt}(\mathtt{idxTree}, \lceil (h - h_0)/8 \rceil) \bmod 2^{h - h_0}\) \
9: \(\mathtt{idxLeaf} \leftarrow \mathtt{toInt}(\mathtt{idxLeaf}, \lceil h_0/8 \rceil) \bmod 2^{h_0}\) \
10: \(\mathrm{ADRS}.\mathtt{setTreeAddress}(\mathtt{idxTree})\) \
11: \(\mathrm{ADRS}.\mathtt{setTypeAndClear}(\mathtt{FORS\_TREE})\) \
12: \(\mathrm{ADRS}.\mathtt{setKeyPairAddress}(\mathtt{idxLeaf})\) \
13: \(\sigma_{\mathtt{FORS}} \leftarrow \mathtt{sign}_{\mathtt{FORS}}(\mathsf{md}, \mathbf{SK}.\mathtt{seed}, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS})\) \
14: \(pk_{\mathtt{FORS}} \leftarrow \mathtt{pkFromSig}_{\mathtt{FORS}}(\sigma_{\mathtt{FORS}}, \mathsf{md}, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS})\) \
15: \(\sigma_{\mathtt{HT}} \leftarrow \mathtt{sign}_{\mathtt{HT}}(pk_{\mathtt{FORS}}, \mathbf{SK}.\mathtt{seed}, \mathbf{PK}.\mathtt{seed}, \mathtt{idxTree}, \mathtt{idxLeaf})\) \
16: \(\sigma \leftarrow \mathbf{R} \parallel \mathtt{ctr}_{\mathtt{FTS}} \parallel \sigma_{\mathtt{FORS}} \parallel \sigma_{\mathtt{HT}}\) \
17: **return** \(\sigma\)

### 1.11 Parameter Sets and Instantiations

We provide 8 parameter sets as shown in Table 1.1. Each parameter set name indicates the bit security against generic classical attacks, and whether the parameter set was designed to create relatively small signatures (`s`) or to have relatively fast signature generation (`f`). A parameter set consists of parameters for the one-time signature (\(n\), \(\mathbf{w}\), and `len`), `XMSS` and the \(\mathtt{CEDRUS}^{\alpha}\) hypertree (\(h\), \(\mathbf{h}\) and \(d\)), the few-time signature (\(k\), \(a\) and \(w'\)) as well as instantiations for the cryptographic functions given in Table 1.2 and Table 1.3.

The functions described in Section 1.3 are instantiated differently in different algorithms as shown in Table 1.2 and Table 1.3. The functions \(\mathbf{PRF}\), \(\mathbf{F}\), \(\mathbf{H}\), and \(\mathbf{T}_l\) are heavily employed in key generation, signing and verification. To increase their efficiency, we pad the \(\mathbf{PK}.\mathtt{seed}\) input to one message block (i.e., 64 bytes) when the functions are instantiated with `SM3` (see Table 1.2). Since `SM3` is designed based on the Merkle-Damgård mode, this approach facilitates the reuse of intermediate state value after one-block computation. Finally, \(\mathrm{ADRS}^c\) in Table 1.2 represent the compression address of ADRS, where \(\mathrm{ADRS}^c\).`layerAddr` is the lowest byte of ADRS.`layerAddr` and \(\mathrm{ADRS}^c\).`addrType` is lowest byte of ADRS.`addrType`, \(\mathrm{ADRS}^c\).`treeAddr` is the lowest 8 bytes of ADRS.`treeAddr`. Therefore, the size of \(\mathrm{ADRS}^c\) is 22-byte, reducing the number of calls `SM3`.

**Warning:** In this document, the cryptographic functions described in Section 1.3 are instantiated with hash functions or eXtended Output Functions (XOF) derived from `SM3`,

<!-- PDF page 36 -->

**Algorithm 21:** \(\mathtt{verifyInternal}_{\mathtt{SLH}}(\mathsf{msg}, \mathbf{SIG}, \mathbf{PK})\)

**Input:** Message \(\mathsf{msg}\), signature \(\mathbf{SIG}\), public key \(\mathbf{PK} = (\mathbf{PK}.\mathtt{seed}, \mathbf{PK}.\mathtt{root})\) \
**Output:** Boolean \
1: **if** \(\lvert\mathbf{SIG}\rvert \ne n + k \cdot (a + 1) \cdot n + d \cdot \mathtt{len} \cdot n + h \cdot n\) **then** \
2: &emsp;**return** false \
3: \(\mathrm{ADRS} \leftarrow \mathtt{toByte}(0, 32)\) \
4: \(\mathbf{R} \leftarrow \mathbf{SIG}.\mathtt{getR}()\) \
5: \(\mathbf{SIG}_{\mathtt{FORS}} \leftarrow \mathbf{SIG}.\mathtt{getSIG}_{\mathtt{FORS}}()\) \
6: \(\mathbf{SIG}_{\mathtt{HT}} \leftarrow \mathbf{SIG}.\mathtt{getSIG}_{\mathtt{HT}}()\) \
7: \(\mathtt{digest} \leftarrow \mathbf{H}_{\mathtt{MSG}}(\mathbf{R}, \mathbf{PK}.\mathtt{seed}, \mathbf{PK}.\mathtt{root}, \mathsf{msg})\) \
8: \(\mathsf{md} \leftarrow \mathtt{digest}\left[0 : \left\lceil \frac{k \cdot (a + \log_2 w')}{8} \right\rceil\right]\) \
9: \(\mathtt{idxTree} \leftarrow \mathtt{digest}\left[\left\lceil \frac{k \cdot (a + \log_2 w')}{8} \right\rceil : \left\lceil \frac{k \cdot (a + \log_2 w')}{8} \right\rceil + \left\lceil \frac{h - h_0}{8} \right\rceil\right]\) \
10: \(\mathtt{idxLeaf} \leftarrow \mathtt{digest}\left[\left\lceil \frac{k \cdot (a + \log_2 w')}{8} \right\rceil + \left\lceil \frac{h - h_0}{8} \right\rceil : \left\lceil \frac{k \cdot (a + \log_2 w')}{8} \right\rceil + \left\lceil \frac{h - h_0}{8} \right\rceil + \left\lceil \frac{h_0}{8} \right\rceil\right]\) \
11: \(\mathtt{idxTree} \leftarrow \mathtt{toInt}(\mathtt{idxTree}, \lceil (h - h_0)/8 \rceil) \bmod 2^{h - h_0}\) \
12: \(\mathtt{idxLeaf} \leftarrow \mathtt{toInt}(\mathtt{idxLeaf}, \lceil h_0/8 \rceil) \bmod 2^{h_0}\) \
13: \(\mathrm{ADRS}.\mathtt{setTreeAddress}(\mathtt{idxTree})\) \
14: \(\mathrm{ADRS}.\mathtt{setTypeAndClear}(\mathtt{PORS\_TREE})\) \
15: \(\mathrm{ADRS}.\mathtt{setKeyPairAddress}(\mathtt{idxLeaf})\) \
16: \(pk_{\mathtt{FORS}} \leftarrow \mathtt{pkFromSig}_{\mathtt{FORS}}(\mathbf{SIG}_{\mathtt{FORS}}, \mathsf{md}, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS})\) \
17: **return** \(\mathtt{verify}_{\mathtt{HT}}(pk_{\mathtt{FORS}}, \mathbf{SIG}_{\mathtt{HT}}, \mathbf{PK}.\mathtt{seed}, \mathtt{idxTree}, \mathtt{idxLeaf}, \mathbf{PK}.\mathtt{root})\)

which are provided in the `API_PKC.zip` file at `https://niccs.org.cn/niccs/Download/API/API_PKC.zip`. These functions are regarded as *ideal* primitives. For example, we assume that \(\mathtt{XOF}_{\mathtt{SM3}}(\mathsf{msg}, 8n)\) provides \(8n\)-bit (classical) security against (2nd) preimage attacks for all \(n \in \mathbb{Z}_+\) even though this is not the case in reality. In particular, we ignore the security flaws due to the Merkle-Damgård construction of `SM3` [4]. These instantiations are made to conform the rules specified by NICCS and to facilitate performance comparisons among submitted algorithms. *The actual security strength of these instances may not reach the specified security level due to dedicated attacks on* `SM3` *and its derived functions.* Eventually, the cryptographic functions described in Section 1.3 should be instantiated with secure hash functions and XOFs.

<!-- PDF page 37 -->

**Table 1.1:** \(\mathtt{CEDRUS}^{\alpha}\) parameter sets

| Algorithm | \(n\) | \(h\) | \(d\) | \(a\) | \(k\) | \(\mathbf{w}\) | \(w'\) | \(\mathtt{len}\) | Classical Sec. (Bits) | Quantum Sec. (Bits) | SK Size (Bytes) | PK Size (Bytes) | Sig Size (Bytes) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| \(\mathtt{CEDRUS}^{\alpha}\)-\(\mathtt{160s}\) | 20 | 68 | 9 | 10 | 16 | \([49]^{2} \times [48]^{28}\) | 8 | 30 | 160 | 80 | 80 | 40 | 10300 |
| \(\mathtt{CEDRUS}^{\alpha}\)-\(\mathtt{160f}\) | 20 | 66 | 17 | 7 | 28 | \([18]^{35} \times [17]^{5}\) | 4 | 40 | 160 | 80 | 80 | 40 | 19420 |
| \(\mathtt{CEDRUS}^{\alpha}\)-\(\mathtt{256s}\) | 32 | 67 | 9 | 12 | 23 | \([46]^{7} \times [45]^{41}\) | 4 | 48 | 256 | 128 | 128 | 64 | 25568 |
| \(\mathtt{CEDRUS}^{\alpha}\)-\(\mathtt{256f}\) | 32 | 65 | 14 | 8 | 45 | \([18]^{63}\) | 2 | 63 | 256 | 128 | 128 | 64 | 43296 |
| \(\mathtt{CEDRUS}^{\alpha}\)-\(\mathtt{384s}\) | 48 | 65 | 8 | 12 | 38 | \([22]^{70} \times [21]^{18}\) | 4 | 88 | 384 | 192 | 192 | 96 | 60672 |
| \(\mathtt{CEDRUS}^{\alpha}\)-\(\mathtt{384f}\) | 48 | 65 | 12 | 10 | 51 | \([30]^{61} \times [29]^{19}\) | 2 | 80 | 384 | 192 | 192 | 96 | 76176 |
| \(\mathtt{CEDRUS}^{\alpha}\)-\(\mathtt{512s}\) | 64 | 65 | 8 | 13 | 47 | \([36]^{49} \times [35]^{52}\) | 4 | 101 | 512 | 256 | 256 | 128 | 98048 |
| \(\mathtt{CEDRUS}^{\alpha}\)-\(\mathtt{512f}\) | 64 | 66 | 11 | 10 | 66 | \([28]^{27} \times [27]^{82}\) | 4 | 109 | 512 | 256 | 256 | 128 | 127488 |

<!-- PDF page 38 -->

**Table 1.2:** Definition of the functions for \(\mathtt{CEDRUS}^{\alpha}\)-\(\mathtt{160}\) and \(\mathtt{CEDRUS}^{\alpha}\)-\(\mathtt{256}\)

| Function | Definition |
| --- | --- |
| \(\mathbf{PRF}_{\mathtt{MSG}}(\mathbf{SK}.\mathtt{prf}, \mathtt{optRand}, M)\) | \(\mathtt{Trunc}_{n}(\mathtt{SM3}(\mathbf{SK}.\mathtt{prf} \parallel \mathtt{optRand} \parallel M))\) |
| \(\mathbf{H}_{\mathtt{MSG}}(\mathbf{R}, \mathbf{PK}.\mathtt{seed}, \mathbf{PK}.\mathtt{root}, M, \mathtt{ctr})\) | \(\mathtt{XOF}_{\mathtt{SM3}}(\mathbf{R} \parallel \mathbf{PK}.\mathtt{seed} \parallel \mathbf{PK}.\mathtt{root} \parallel M \parallel \mathtt{ctr}, 8m)\) |
| \(\mathbf{PRF}(\mathbf{PK}.\mathtt{seed}, \mathbf{SK}.\mathtt{seed}, \mathrm{ADRS})\) | \(\mathtt{Trunc}_{n}(\mathtt{SM3}(\mathbf{PK}.\mathtt{seed} \parallel \mathtt{toByte}(0, 64 - n) \parallel \mathrm{ADRS}^{c} \parallel \mathbf{SK}.\mathtt{seed}, 8n))\) |
| \(\mathbf{F}(\mathbf{PK}.\mathtt{seed}, \mathrm{ADRS}, M_{1})\) | \(\mathtt{Trunc}_{n}(\mathtt{SM3}(\mathbf{PK}.\mathtt{seed} \parallel \mathtt{toByte}(0, 64 - n) \parallel \mathrm{ADRS}^{c} \parallel M_{1}, 8n))\) |
| \(\mathbf{H}(\mathbf{PK}.\mathtt{seed}, \mathrm{ADRS}, M_{2})\) | \(\mathtt{Trunc}_{n}(\mathtt{SM3}(\mathbf{PK}.\mathtt{seed} \parallel \mathtt{toByte}(0, 64 - n) \parallel \mathrm{ADRS}^{c} \parallel M_{2}, 8n))\) |
| \(\mathbf{T}_{l}(\mathbf{PK}.\mathtt{seed}, \mathrm{ADRS}, M)\) | \(\mathtt{Trunc}_{n}(\mathtt{SM3}(\mathbf{PK}.\mathtt{seed} \parallel \mathtt{toByte}(0, 64 - n) \parallel \mathrm{ADRS}^{c} \parallel M, 8n))\) |

<!-- PDF page 39 -->

**Table 1.3:** Definition of the functions for \(\mathtt{CEDRUS}^{\alpha}\)-\(\mathtt{384}\) \(\mathtt{CEDRUS}^{\alpha}\)-\(\mathtt{512}\)

| Function | Definition |
| --- | --- |
| \(\mathbf{PRF}_{\mathtt{MSG}}(\mathbf{SK}.\mathtt{prf}, \mathtt{optRand}, M)\) | \(\mathtt{XOF}_{\mathtt{SM3}}(\mathbf{SK}.\mathtt{prf} \parallel \mathtt{optRand} \parallel M, 8n)\) |
| \(\mathbf{H}_{\mathtt{MSG}}(\mathbf{R}, \mathbf{PK}.\mathtt{seed}, \mathbf{PK}.\mathtt{root}, M, \mathtt{ctr})\) | \(\mathtt{XOF}_{\mathtt{SM3}}(\mathbf{R} \parallel \mathbf{PK}.\mathtt{seed} \parallel \mathbf{PK}.\mathtt{root} \parallel M \parallel \mathtt{ctr}, 8m)\) |
| \(\mathbf{PRF}(\mathbf{PK}.\mathtt{seed}, \mathbf{SK}.\mathtt{seed}, \mathrm{ADRS})\) | \(\mathtt{XOF}_{\mathtt{SM3}}(\mathbf{PK}.\mathtt{seed} \parallel \mathrm{ADRS} \parallel \mathbf{SK}.\mathtt{seed}, 8n)\) |
| \(\mathbf{F}(\mathbf{PK}.\mathtt{seed}, \mathrm{ADRS}, M_{1})\) | \(\mathtt{XOF}_{\mathtt{SM3}}(\mathbf{PK}.\mathtt{seed} \parallel \mathrm{ADRS} \parallel M_{1}, 8n)\) |
| \(\mathbf{H}(\mathbf{PK}.\mathtt{seed}, \mathrm{ADRS}, M_{2})\) | \(\mathtt{XOF}_{\mathtt{SM3}}(\mathbf{PK}.\mathtt{seed} \parallel \mathrm{ADRS} \parallel M_{2}, 8n)\) |
| \(\mathbf{T}_{l}(\mathbf{PK}.\mathtt{seed}, \mathrm{ADRS}, M)\) | \(\mathtt{XOF}_{\mathtt{SM3}}(\mathbf{PK}.\mathtt{seed} \parallel \mathrm{ADRS} \parallel M, 8n)\) |

<!-- PDF page 40 -->

<!-- blank page -->

<!-- PDF page 41 -->

## Chapter 2 Design Rationale

The \(\mathtt{SPHINCS}^{+}\) framework provides the underlying architecture for modern quantum resistant stateless hash-based signatures. Notable examples include the NIST standard \(\mathtt{SLH\text{-}DSA}\) [5] and its recent variants [3, 6, 2, 7]. We extend the hypertree structure that underlies the \(\mathtt{SPHINCS}^{+}\) framework by allowing trees of different heights to appear on different layers, and we plug generalized hash-based one-time signatures with chains of different lengths into the hypertree. Moreover, we optimize the few time signatures based on the forced pruning technique. These optimizations lead to enlarged design space, opening up the possibility for finer-grained trade-offs. This chapter gives the rationale behind the building blocks (including the inhomogeneous \(\mathtt{WOTS}^{\mathtt{C}}\) one-time signature), and the \(\mathtt{CEDRUS}^{\alpha}\) hypertree framework.

### 2.1 Notations and Preliminaries

For a finite set \(\mathbb{G}\), the number of elements in \(\mathbb{G}\) is denoted by \(\lvert\mathbb{G}\rvert\). We use \(\mathbb{Z}_{+}\) to denote the set of all positive integers and let \(\mathbb{N} = \mathbb{Z}_{+} \cup \{0\}\). The set of real numbers is denoted by \(\mathbb{R}\). Let \(\mathbb{F}_{2} = \{0, 1\}\) be the binary field and \(\mathbb{F}_{2}^{8n}\) be the set of all \(n\)-byte strings. For a positive integer \(w\), \([w]\) is defined to be the set \(\{0, \cdots, w - 1\}\). The Cartesian product of two sets \(\mathbb{A}\) and \(\mathbb{B}\) is represented by \(\mathbb{A} \times \mathbb{B}\). For \(\mathbf{w} = (w_{0}, \cdots, w_{l-1}) \in \mathbb{Z}_{+}^{l}\), the set \([w_{0}] \times \cdots \times [w_{l-1}]\) is abbreviated as \(\prod_{j=0}^{l-1} [w_{j}]\). When \(w_{0} = \cdots = w_{l-1} = w\), \(\prod_{j=0}^{l-1} [w_{j}] = [w]^{l}\). For \(i \in \mathbb{N}\) and \(m \in \mathbb{Z}_{+}\), \(\mathtt{Bin}(i, m)\) is the \(m\)-bit binary representation of \(i\). For example, \(\mathtt{Bin}(5, 8)\) = `00000101`. Let \(x\) be a binary string, \(\mathtt{Int}(x)\) denotes the unsigned integer it represents.

**Definition 1.** Let \(\mathbf{a} = (a_{0}, \cdots, a_{l-1})\) and \(\mathbf{b} = (b_{0}, \cdots, b_{l-1})\) be elements in \(\mathbb{N}^{l}\). Then, \(\mathbf{a}\) and \(\mathbf{b}\) are comparable if \(a_{i} \le b_{i}\) for all \(i \in \{0, \cdots, l-1\}\) or \(b_{i} \le a_{i}\) for all \(i \in \{0, \cdots, l-1\}\). A set \(\mathbb{A} \subseteq \mathbb{N}^{l}\) is incomparable if \(\lvert\mathbb{A}\rvert = 1\) or any two different elements in \(\mathbb{A}\) are incomparable and a function \(f : \mathbb{F}_{2}^{8n} \to \mathbb{B} \subseteq \mathbb{N}^{l}\) is incomparable if \(f(\mathbb{F}_{2}^{8n}) \subseteq \mathbb{B}\) is incomparable.

**Definition 2.** A set \(\mathbb{D} \subseteq \mathbb{R}^{n}\) is convex if for any \((x, y) \in \mathbb{D} \times \mathbb{D}\) and \(0 \le \lambda \le 1\), \(\lambda x + (1 - \lambda)y \in \mathbb{D}\). Let \(f : \mathbb{D} \to \mathbb{R}\) be a real-valued function defined over a convex set \(\mathbb{D}\). \(f\) is called a convex function if for any \((x, y) \in \mathbb{D} \times \mathbb{D}\) and \(0 \le \lambda \le 1\), \(f(\lambda x + (1 - \lambda)y) \le \lambda f(x) + (1 - \lambda)f(y)\).

**Theorem 1 (Jensen's Inequality).** Let \(f : \mathbb{R} \to \mathbb{R}\) be a convex function. For any \((x_{0}, \cdots, x_{d-1}) \in \mathbb{R}^{d}\), and \((\lambda_{0}, \cdots, \lambda_{d-1}) \in \mathbb{R}_{+}^{d}\) with \(\sum_{i=0}^{d-1} \lambda_{i} = 1\),

\[
f\left(\sum_{i=0}^{d-1} \lambda_{i} x_{i}\right) \le \sum_{i=0}^{d-1} \lambda_{i} f(x_{i}),
\]

<!-- PDF page 42 -->

and the equality holds if and only if \(x_{0} = \cdots = x_{d-1}\).

**Lemma 2.** Let \(x_{0}, \cdots, x_{d-1}\) be positive integers with \(x_{0} \le x_{1} \le \cdots \le x_{d-1}\) and \(x_{0} + \cdots + x_{d-1} = h\). If \(\lvert x_{i} - x_{j}\rvert \le 1\) for any \((i, j) \in [d] \times [d]\), then \(x_{0} = \cdots = x_{d-k-1} = \lfloor \frac{h}{d} \rfloor\) and \(x_{d-k} = \cdots = x_{d-1} = \lceil \frac{h}{d} \rceil\), where \(k = h - d \cdot \lfloor \frac{h}{d} \rfloor\).

*Proof.* See [2].

**Definition 3.** For given positive integers \(A\) and \(l\), we define the notation

\[
\left\langle \frac{A}{l} \right\rangle = \min_{\substack{(x_{0}, \cdots, x_{l-1}) \in \mathbb{Z}_{+}^{l} \\ x_{0} + \cdots + x_{l-1} = A}} \sum_{i=0}^{l-1} 2^{x_{i}} .
\]

**Lemma 3.** For given positive integers \(A\) and \(l\),

\[
\left\langle \frac{A}{l} \right\rangle = \min_{\substack{(x_{0}, \cdots, x_{l-1}) \in \mathbb{Z}_{+}^{l} \\ x_{0} + \cdots + x_{l-1} = A}} \sum_{i=0}^{l-1} 2^{x_{i}} = (l - k) \cdot 2^{\lfloor A/l \rfloor} + k \cdot 2^{\lceil A/l \rceil},
\]

where \(k = A - l \cdot \lfloor \frac{A}{l} \rfloor\). That is, \(\sum_{i=0}^{l-1} 2^{x_{i}}\) reaches its minimum when \((l - k)\) \(x_{i}\)'s take on the value \(\lfloor \frac{A}{l} \rfloor\), and \(k\) \(x_{i}\)'s take on the value \(\lceil \frac{A}{l} \rceil\).

*Proof.* See [2].

### 2.2 The Inhomogeneous \(\mathtt{WOTS}^{\alpha}\) One-time Signature

Since in our framework, messages to be signed by a one-time signature scheme are typically the roots of certain hash trees, we restrict the message space of a one-time signature to be \(\mathbb{B}^{n}\), i.e., the set of all \(n\)-byte strings. In addition, we present the construction using hash functions modeled as random oracles. We note, however, that modern hash-based one-time signatures rely on the so-called tweakable hash functions, and we expect all of our results to naturally carry over to that setting as well.

Let \(\mathsf{H} : \mathbb{F}_{2}^{*} \to \mathbb{F}_{2}^{8n}\) be a random oracle, \(\mathtt{len} \in \mathbb{Z}_{+}\), and \(\mathbf{w} = (w_{0}, \cdots, w_{\mathtt{len}-1}) \in \mathbb{Z}_{+}^{\mathtt{len}}\), such that \(\mathcal{C}_{\mathsf{s}}\left(\prod_{j=0}^{\mathtt{len}-1} [w_{j}]\right) \ge \lvert\mathbb{F}_{2}^{8n}\rvert\), where \(\mathsf{s} = \left\lfloor \frac{\sum_{i=0}^{\mathtt{len}-1} (w_{i}-1)}{2} \right\rfloor\). Then, we can construct a one-time signature scheme

\[
\mathsf{OTS}[\mathsf{H}, \mathbb{F}_{2}^{8n}, \mathtt{len}, \mathbf{w} = (w_{0}, \cdots, w_{l-1})] = (\mathsf{Gen}, \mathsf{Sign}, \mathsf{Ver})
\]

as follows the following construction.

**Construction 1.** \(\Phi = \mathsf{OTS}[\mathsf{H}, \mathbb{F}_{2}^{8n}, \mathtt{len}, \mathbf{w} = (w_{0}, \cdots, w_{l-1})] = (\mathsf{Gen}, \mathsf{Sign}, \mathsf{Ver})\) is a one-time signature scheme with message space \(\mathbb{F}_{2}^{8n}\) such that

- \((\mathsf{sk}, \mathsf{pk}) \leftarrow \mathsf{Gen}(1^{8n})\):

    - For \(i \in [\mathtt{len}]\): \(\mathsf{sk}_{i} \xleftarrow{\$} \mathbb{F}_{2}^{8n}\), \(\mathsf{pk}_{i} \leftarrow \mathsf{H}^{w_{i}-1}(\mathsf{sk}_{\mathsf{i}})\)
    - \(\mathsf{sk} := (\mathsf{sk}_{0}, \cdots, \mathsf{sk}_{\mathtt{len}-1})\), \(\mathsf{pk} := (\mathsf{pk}_{0}, \cdots, \mathsf{pk}_{\mathtt{len}-1})\)

- \(\sigma \leftarrow \mathsf{Sign}(\mathsf{sk}, \mathsf{m})\):

<!-- PDF page 43 -->

- \(x := (x_{0}, \cdots, x_{\mathtt{len}-1}) \leftarrow \rho_{\mathbf{w}}^{\mathsf{s}}(\mathtt{Int}(\mathsf{m}))\)
- For \(i \in [\mathtt{len}]\): \(\sigma_{i} \leftarrow \mathsf{H}^{x_{i}}(\mathsf{sk}_{i})\)
- \(\sigma := (\sigma_{0}, \cdots, \sigma_{\mathtt{len}-1}) \in [w_{0}] \times \cdots \times [w_{\mathtt{len}-1}]\)

- \(b \leftarrow \mathsf{Ver}(\mathsf{pk}, \mathsf{m}, \sigma)\):

    - \((y_{0}, \cdots, y_{\mathtt{len}-1}) \leftarrow \sigma\)
    - \(x = (x_{0}, \cdots, x_{\mathtt{len}-1}) \leftarrow \rho_{\mathbf{w}}^{\mathsf{s}}(\mathtt{Int}(\mathsf{m}))\)
    - For \(i \in [\mathtt{len}]\): \(\mathsf{pk}_{i}' \leftarrow \mathsf{H}^{w_{i}-1-x_{i}}(y_{i})\)
    - \(b := (\mathsf{pk}_{0} = \mathsf{pk}_{0}') \wedge \cdots \wedge (\mathsf{pk}_{\mathtt{len}-1} = \mathsf{pk}_{\mathtt{len}-1}')\)

Note that in existing one-time signatures employed in hash-based signature schemes [5, 6, 8, 3], \(w_{0} = \cdots = w_{l-1} = w\), that is, the virtual hash chains produced by the schemes are of the same length. However, we emphasize that the security proofs for one-time signature schemes based on hash chains with the same length naturally carry over to the general case where \((w_{0}, \cdots, w_{l-1})\) can take any value in \(\mathbb{Z}_{+}^{\mathtt{len}}\). Allowing chains with different lengths enlarges the design space, potentially leading to improved signature size, signing and verification performance.

Let \(\mathfrak{C}_{\mathsf{Sign}}(\Phi)\), \(\mathfrak{C}_{\mathsf{Ver}}(\Phi)\), and \(\mathfrak{C}_{\mathsf{Size}}(\Phi)\) denote the signing cost, verification cost, and signature size of \(\Phi\), respectively. According to Construction 1, we have the following estimation

\[
\begin{cases}
\mathfrak{C}_{\mathsf{Size}}(\Phi) = \mathtt{len} \cdot n \\
\mathfrak{C}_{\mathsf{Sign}}(\Phi) = \left\lfloor \dfrac{(w_{0}-1) + \cdots + (w_{\mathtt{len}-1}-1)}{2} \right\rfloor + \mathtt{len} \\
\mathfrak{C}_{\mathsf{Ver}}(\Phi) = \left\lceil \dfrac{(w_{0}-1) + \cdots + (w_{\mathtt{len}-1}-1)}{2} \right\rceil
\end{cases} , \tag{2.1}
\]

where the unit for \(\mathfrak{C}_{\mathsf{Sign}}(\Psi)\) and \(\mathfrak{C}_{\mathsf{Ver}}(\Psi)\) is the number of hash function evaluations and the unit for \(\mathfrak{C}_{\mathsf{Size}}(\Psi)\) is the number of bytes.

### 2.3 The \(\mathtt{CEDRUS}^{\alpha}\) Hypertree

The structure of the \(\mathtt{CEDRUS}^{\alpha}\) virtual hypertree is described in Section 1.4. In our scheme, the height of the \(\mathtt{XMSS}\) trees in layer \(i\) of the \(d\)-layer hypertree is \(h_{i}\), while in existing hash-based signature schemes, \(h_{0} = \cdots = h_{d-1}\). In short, we allow trees in different layers to be of different heights (but trees in the same layer are of the same height), which enlarges the design space. Let \(\mathfrak{C}_{\mathsf{Sign}}(\Psi)\), \(\mathfrak{C}_{\mathsf{Ver}}(\Psi)\), and \(\mathfrak{C}_{\mathsf{Size}}(\Psi)\) denotes the signing cost, verification cost, and signature size of \(\Psi\) respectively for the hypertree signature described in Section 1.8. Then, we have the following estimation

\[
\begin{cases}
\mathfrak{C}_{\mathsf{Size}}(\Psi) = d \cdot \mathtt{len} \cdot n + h \cdot n \\
\mathfrak{C}_{\mathsf{Sign}}(\Psi) = d \cdot \left( \left\lfloor \dfrac{(w_{0}-1) + \cdots + (w_{\mathtt{len}-1}-1)}{2} \right\rfloor + \mathtt{len} \right) + (2^{h_{0}} - 1) + \cdots + (2^{h_{d-1}} - 1) \\
\mathfrak{C}_{\mathsf{Ver}}(\Psi) = d \cdot \left( \left\lceil \dfrac{(w_{0}-1) + \cdots + (w_{\mathtt{len}-1}-1)}{2} \right\rceil \right) + h
\end{cases} , \tag{2.2}
\]

where the unit for \(\mathfrak{C}_{\mathsf{Sign}}(\Psi)\) and \(\mathfrak{C}_{\mathsf{Ver}}(\Psi)\) is the number of hash function evaluations and the unit for \(\mathfrak{C}_{\mathsf{Size}}(\Psi)\) is the number of bytes. For a given value of \((\mathtt{len}, \mathbf{w}, h, d, n)\), according to Lemma 3 and Equation (2.2), setting \(h_{0} = \cdots = h_{k-1} = \lceil \frac{h}{d} \rceil\) and \(h_{k} = \cdots = h_{d-1} = \lfloor \frac{h}{d} \rfloor\) minimizes \(\mathfrak{C}_{\mathsf{Sign}}(\Psi)\), i.e., there is in essence a unique optimal value for \((h_{0}, \cdots, h_{d-1})\). Note that we choose \(h_{0} = \cdots = h_{k-1} = \lceil \frac{h}{d} \rceil\) rather \(h_{0} = \cdots = h_{k-1} = \lfloor \frac{h}{d} \rfloor\) since it leads to better performance for \(\mathtt{CEDRUS}^{\alpha}\) key generation.

<!-- PDF page 44 -->

<!-- blank page -->

<!-- PDF page 45 -->

## Chapter 3 Security Analysis

### 3.1 Security Reduction

Since the one-time signature scheme and the \(\mathtt{XMSS}\) trees with different heights do not affect the security proof given in [6], we refer the reader to [6] for the security reduction.

### 3.2 Concrete Security

We focus on our security analysis on the case where an attacker forges a \(\mathtt{CEDRUS}^{\alpha}\) signature by forging a \(\mathtt{FORC}\) few-time signature for a unsigned message based on the information released as part of many \(\mathtt{CEDRUS}^{\alpha}\) signatures issued previously without computing a (2nd) preimage of the underlying hash functions. Other strategies of generating a forgery are either covered by the existing analysis of the \(\mathtt{SPHINCS}^{+}\) framework or have a trivial complexity of about \(\mathcal{O}(2^{8n})\).

Let \(q_{\mathtt{sig}}\) be the number of signing queries overall. Then, the probability that a given \(\mathtt{FORC}\) instance is used exactly \(q\) times is about

\[
\phi(q) = \binom{q_{\mathtt{sig}}}{q} \left(1 - \frac{1}{2^{h}}\right)^{q_{\mathtt{sig}}-q} \left(\frac{1}{2^{h}}\right)^{q} . \tag{3.1}
\]

Let \(p_{\mathtt{Succ}}^{\mathtt{FTS}}(q)\) be the probability that any given \(q\) signing queries of a specific \(\mathtt{FORC}\) instance can be used to successfully produce a forgery. Then, the probability \(p_{\mathtt{Succ}}(q_{\mathtt{sig}})\) of successfully producing a \(\mathtt{CEDRUS}^{\alpha}\) signature with \(q_{\mathtt{sig}}\) signing queries is about

\[
p_{\mathtt{Succ}}(q_{\mathtt{sig}}) = \sum_{q=0}^{q_{\mathtt{sig}}} \binom{q_{\mathtt{sig}}}{q} \left(1 - \frac{1}{2^{h}}\right)^{q_{\mathtt{sig}}-q} \left(\frac{1}{2^{h}}\right)^{q} p_{\mathtt{Succ}}^{\mathtt{FTS}}(q), \tag{3.2}
\]

where \(p_{\mathtt{Succ}}^{\mathtt{FTS}}(q) = \left(1 - \left(1 - \frac{1}{2^{a}} \cdot \frac{w'+1}{2w'}\right)^{q}\right)^{k}\).

<!-- PDF page 46 -->

<!-- blank page -->

<!-- PDF page 47 -->

## Chapter 4

## Performance Analysis

In this chapter, we analyze the performance of our design, implement instances with the parameter sets defined in Section 1.11, and report on benchmark results.

### 4.1 Theoretical Performance Analysis

A \(\mathtt{CEDRUS}^{\alpha}\) signature contains an \(n\)-byte randomizer, an \(k \cdot (a + 1) \cdot n\)-byte FORC signature, \(d\) \(\mathtt{len} \cdot n\)-byte \(\mathtt{WOTS}^{\alpha}\) signatures, and \(h\) \(n\)-byte authentication nodes. Therefore, the total size of a \(\mathtt{CEDRUS}^{\alpha}\) signature is

\[
n + k \cdot (a + 1) \cdot n + d \cdot \mathtt{len} \cdot n + h \cdot n \tag{4.1}
\]

bytes in length. Next, we analyze the performances of key generation, signing, and verification in terms of the number of hash function calls.

**Key Generation Performance.** The complexity of key generation is dominated by the complexity of computing the root of the top-level XMSS tree (Line 3 of Algorithm 19). Let \(\mathfrak{C}_{\mathtt{xmssNode}}(z)\) be the number of hash function evaluations of

\[
\mathtt{xmssNode}(\mathbf{SK}.\mathtt{seed}, i, z, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS}).
\]

Then, according to Algorithm 8, we have

\[
\begin{cases}
\mathfrak{C}_{\mathtt{xmssNode}}(z) = 2\mathfrak{C}_{\mathtt{xmssNode}}(z - 1) + 1 \\
\mathfrak{C}_{\mathtt{xmssNode}}(0) = \mathtt{len} + (w_0 - 1) + \cdots + (w_{\mathtt{len}-1} - 1) + 1 = w_0 + \cdots + w_{\mathtt{len}-1} + 1
\end{cases} \tag{4.2}
\]

Solving the recurrence given by Equation (4.2) gives \(\mathfrak{C}_{\mathtt{xmssNode}}(z) = 2^z \cdot \mathfrak{C}_{\mathtt{xmssNode}}(0) + 2^z - 1\). Therefore, it requires about

\[
(w_0 + \cdots + w_{\mathtt{len}-1} + 2) \cdot 2^{h_{d-1}} - 1 \tag{4.3}
\]

hash function evaluations.

**Signing Performance.** The \(\mathtt{CEDRUS}^{\alpha}\) signing process involves one hash function call to compute the initial `digest`, one FORC signing operation, one call to \(\mathtt{pkFromSig}_{\mathtt{FORC}}()\) to compute the root of the FORC tree (Algorithm 18), \(d\) \(\mathtt{WOTS}^{\alpha}\) signing operations, the computation

<!-- PDF page 48 -->

of \(h\) authentication nodes, and \(d - 1\) calls to \(\mathtt{pkFromSig}_{\mathtt{XMSS}}()\) to compute the roots of the XMSS trees (Algorithm 10), requiring \(h\) hash evaluations in total.

Let us first investigate the complexity of one FORS signing operation. It includes \(k\) hash evaluations for generating the \(k\) secret \(n\)-byte elements, \(k \cdot (\mathfrak{C}_{\mathtt{FTSNode}}(0) + \cdots + \mathfrak{C}_{\mathtt{FTSNode}}(a-1)) = k \cdot (3 \cdot 2^a - a - 3)\) hash evaluations to compute the authentication nodes, where \(\mathfrak{C}_{\mathtt{FTSNode}}(0) = 2\), and \(\mathfrak{C}_{\mathtt{FTSNode}}(z) = 2\mathfrak{C}_{\mathtt{FTSNode}}(z - 1) + 1\), In short,

\[
\mathfrak{C}_{\mathtt{FTS}}(t, k) = k + k \cdot (3 \cdot 2^a - a - 3)
\]

To generate one \(\mathtt{WOTS}^{\alpha}\) signature, it takes about

\[
\mathfrak{C}_{\mathtt{Sign}_{\mathtt{OTS}}}(\mathbf{w}, \mathtt{len}) = \left\lfloor \frac{(w_0 - 1) + \cdots + (w_{\mathtt{len}-1} - 1)}{2} \right\rfloor + \mathtt{len} \tag{4.4}
\]

hash evaluations. Let \(\mathfrak{C}_{\mathtt{xmssAuth}}(h_i)\) be the number of hash evaluations required to compute the authentication nodes of an XMSS tree with height \(h_i\). Then,

\[
\begin{aligned}
\mathfrak{C}_{\mathtt{xmssAuth}}(h_i) &= \mathfrak{C}_{\mathtt{xmssNode}}(0) + \cdots + \mathfrak{C}_{\mathtt{xmssNode}}(h_i - 1) \\
&= (\mathfrak{C}_{\mathtt{xmssNode}}(0) \cdot 2^0 + 2^0 - 1) + \cdots + (\mathfrak{C}_{\mathtt{xmssNode}}(0) \cdot 2^{h_i - 1} + 2^{h_i - 1} - 1) \\
&= \mathfrak{C}_{\mathtt{xmssNode}}(0) \cdot (2^{h_i} - 1) + (2^{h_i} - 1) - h_i .
\end{aligned} \tag{4.5}
\]

Consequently, the signing process takes about

\[
1 + \mathfrak{C}_{\mathtt{FTS}}(t, k) + d \cdot \mathfrak{C}_{\mathtt{Sign}_{\mathtt{OTS}}}(\mathbf{w}, \mathtt{len}) + \sum_{i=0}^{d-1} \mathfrak{C}_{\mathtt{xmssAuth}}(h_i) + h,
\]

which is

\[
1 + \mathfrak{C}_{\mathtt{FTS}}(t, k) + d \cdot \mathfrak{C}_{\mathtt{Sign}_{\mathtt{OTS}}}(\mathbf{w}, \mathtt{len}) + (\mathfrak{C}_{\mathtt{xmssNode}}(0) + 1) \left( \left( \sum_{i=0}^{d-1} 2^{h_i} \right) - d \right)
\]

hash evaluations to generate one \(\mathtt{CEDRUS}^{\alpha}\) signature.

**Verification Performance.** Verification involves one hash call to compute the initial `digest`. One call to \(\mathtt{pkFromSig}_{\mathtt{PORS}}()\), which requires \(k \cdot a + 1\) hash function calls. One call to \(\mathtt{verify}_{\mathtt{HT}}()\), which requires \(\left\lceil \frac{(w_0 - 1) + \cdots + (w_{l-1} - 1)}{2} \right\rceil \cdot d + h\) hash function calls. It takes

\[
1 + (k \cdot a + 1) + \left( \left\lceil \frac{(w_0 - 1) + \cdots + (w_{l-1} - 1)}{2} \right\rceil \cdot d + h \right) \tag{4.6}
\]

hash evaluations to verify one \(\mathtt{CEDRUS}^{\alpha}\) signature.

### 4.2 Implementations and Benchmarks

We implement the \(\mathtt{CEDRUS}^{\alpha}\) instances for the defined parameter sets given in Section 1.11, the theoretical analysis are listed in Table 4.1, and the benchmark resulting cycle counts are listed in Table 4.2. All of the results are obtained from running our codes compiled with `gcc-11.4.0-O3-march=native-fomit-frame-pointer-flto` on a Ubuntu 22.04 machine with Intel Core i5-1135G7 CPU and 16GB RAM. It should be noted that, in the AVX2-optimized implementation, we did not optimize the hash function itself. Instead, we still use the reference hash implementation provided in the official `API_PKC.zip`.

<!-- PDF page 49 -->

**Table 4.1:** A theoretical analysis of the performance of the proposed signature algorithms

| Scheme | PK Size (Bytes) | SK Size (Bytes) | Signature Size (Bytes) | Signing (#Hash call) | Verification (#Hash call) |
| --- | --- | --- | --- | --- | --- |
| CEDRUS\(^{\alpha}\)-160s | 40 | 80 | 10300 | 2743319 | 6710 |
| CEDRUS\(^{\alpha}\)-160f | 40 | 80 | 19420 | 199011 | 6120 |
| CEDRUS\(^{\alpha}\)-256s | 64 | 128 | 25568 | 4163230 | 9975 |
| CEDRUS\(^{\alpha}\)-256f | 64 | 128 | 43296 | 456199 | 8019 |
| CEDRUS\(^{\alpha}\)-384s | 96 | 192 | 60672 | 5347900 | 7993 |
| CEDRUS\(^{\alpha}\)-384f | 96 | 192 | 76176 | 1490831 | 14489 |
| CEDRUS\(^{\alpha}\)-512s | 128 | 256 | 98048 | 10555995 | 14800 |
| CEDRUS\(^{\alpha}\)-512f | 128 | 256 | 127488 | 2481272 | 16731 |

**Table 4.2:** Benchmark results for the proposed signature algorithms

| Scheme | Key Generation (cycles) | Signing (cycles) | Verification (cycles) |
| --- | --- | --- | --- |
| CEDRUS\(^{\alpha}\)-160s | 334855475 | 4973413079 | 12237234 |
| CEDRUS\(^{\alpha}\)-160f | 11253560 | 365227595 | 11368588 |
| CEDRUS\(^{\alpha}\)-256s | 508682968 | 7738937102 | 18762819 |
| CEDRUS\(^{\alpha}\)-256f | 36556224 | 974104514 | 19860937 |
| CEDRUS\(^{\alpha}\)-384s | 2701027283 | 29222821110 | 45102874 |
| CEDRUS\(^{\alpha}\)-384f | 435231937 | 8580012818 | 83764473 |
| CEDRUS\(^{\alpha}\)-512s | 5499485228 | 57965845699 | 82986215 |
| CEDRUS\(^{\alpha}\)-512f | 1056815134 | 13883220327 | 97488988 |

<!-- PDF page 50 -->

<!-- blank page -->

<!-- PDF page 51 -->

## Chapter 5

## Feature Overview

In this chapter, we summarize the new techniques employed in our design for improving the cost and performance of stateless hash-based signature schemes. Also, we discuss the advantages and limitations of the CEDRUS\(^{\alpha}\) hash-based signature scheme.

### 5.1 Techniques for Improving the SPHINCS<sup>+</sup> Framework

The SPHINCS<sup>+</sup> framework provides the underlying architecture for modern quantum resistant stateless hash-based signatures. Notable examples include the NIST standard SLH-DSA and its recent variants such as SPHINCS-\(\alpha\) and SPHINCS<sup>+</sup>C. We extend the hypertree structure that underlies the SPHINCS-\(\alpha\) framework [3] by allowing trees of different heights to appear on different layers, and we plug generalized hash-based one-time signatures with chains of different lengths into the hypertree. These techniques lead to enlarged design space, opening up the possibility for finer-grained trade-offs.

**The CEDRUS\(^{\alpha}\) Hypertree.** We further extend the hypertree structure of SPHINCS<sup>+</sup> and its variants by allowing the Merkle-like trees in different layers to have different heights. Let \(h > 0\) be the total height and \(d\) be the number of layers such that \(h = h_0 + \cdots + h_{d-1}\), where \(h_i > 0\) is the height of the trees in the \(i\)-th layer of the extended hypertree. For a given \(h\), we show that in essence there is a unique choice of \((h_0, \cdots, h_{d-1})\) that optimizes the performance.

**One-time Signatures.** We generalize the one-time signatures based on hash chains with chains of different lengths, and the resulting design is named as *inhomogeneous* hash-chain-based one-time signatures. In particular, we propose an *inhomogeneous* hash-chain-based one-time signature scheme based on WOTS\(^{\alpha}\) Simply plugging the inhomogeneous one-time signatures into SPHINCS<sup>+</sup> and its variants leads to size and signing and verification speed improvements.

### 5.2 Advantages and Limitations

The advantages and limitations of CEDRUS\(^{\alpha}\) can be summarized as follows. It is widely regarded as one of the most conservative designs among post-quantum signature schemes, yet it comes with the inefficiencies in terms of signature size and speed. Below, we examine its

<!-- PDF page 52 -->

advantages and limitations in greater detail.

**Minimal Security Assumptions.** Unlike other post-quantum cryptographic schemes, including both signature and public-key encryption designs, CEDRUS\(^{\alpha}\) does not rely on any newly introduced intractability assumption. Its security is based solely on well-studied assumptions regarding the underlying hash function. While any practical signature scheme supporting arbitrary-length input requires a secure hash function, CEDRUS\(^{\alpha}\) offers an added layer of robustness: even a collision attack on the hash function does not compromise its security. This is a notable advantage in light of successful collision attacks against algorithms such as `MD5` and `SHA-1`, especially considering that second-preimage resistance remains unbroken for `MD5`. Furthermore, the cryptographic community has developed a solid understanding of (exact) hash-function security, particularly following the recent `SHA3` competition. This stands in contrast to the relatively novel mathematical problems employed in other branches of post-quantum cryptography. Although some of those problems have been known for a long time, accurately estimating the hardness of solving concrete instances remains far less mature.

**Small key sizes.** An additional advantage of CEDRUS\(^{\alpha}\) lies in its compact key sizes, particularly that of the public key. In many practical applications where certificates or certificate chains are routinely exchanged. The small public key size of CEDRUS\(^{\alpha}\) thus translates into tangible savings in bandwidth and storage in such deployment scenarios.

**Signature size and speed.** The primary drawback of CEDRUS\(^{\alpha}\) lies in its signing speed and signature size: it is not designed to compete as the fastest or most compact signature scheme. Nevertheless, the framework offers a wide range of possible trade-offs, allowing parameters to be adjusted as long as at least one of the two limitations – moderately slow signing or moderately large signatures – can be accommodated. Moreover, CEDRUS\(^{\alpha}\) is fairly efficient in signature verification, a feature that makes it well-suited for application scenarios such as secure software updates, where verification performance is often more critical than signing speed.

<!-- PDF page 53 -->

## Bibliography

[1] NICCS. Call for Proposals for the Next-generation Public-Key Cryptographic Algorithms, 2025. `https://www.niccs.org.cn/niccs/Notice/pc/content/content_1975896137741635584.html`.

[2] Zhen Qin and Siwei Sun. Extending the SPHINCS<sup>+</sup> framework: Varying the tree heights and chain lengths. Cryptology ePrint Archive, Paper 2025/2236, 2025. `https://eprint.iacr.org/2025/2236`.

[3] Kaiyi Zhang, Hongrui Cui, and Yu Yu. Revisiting the Constant-Sum Winternitz One-Time Signature with Applications to SPHINCS<sup>+</sup> and XMSS. In Helena Handschuh and Anna Lysyanskaya, editors, *Advances in Cryptology - CRYPTO 2023 - 43rd Annual International Cryptology Conference, CRYPTO 2023, Santa Barbara, CA, USA, August 20-24, 2023, Proceedings, Part V*, volume 14085 of *Lecture Notes in Computer Science*, pages 455–483. Springer, 2023.

[4] Ray A. Perlner, John Kelsey, and David A. Cooper. Breaking category five SPHINCS<sup>+</sup> with SHA-256. In Jung Hee Cheon and Thomas Johansson, editors, *Post-Quantum Cryptography - 13th International Workshop, PQCrypto 2022, Virtual Event, September 28-30, 2022, Proceedings*, volume 13512 of *Lecture Notes in Computer Science*, pages 501–522. Springer, 2022.

[5] NIST. Stateless Hash-Based Digital Signature Standard. Federal Information Processing Standards Publication, FIPS 205, 2024. `https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf`.

[6] Andreas Hülsing, Mikhail A. Kudinov, Eyal Ronen, and Eylon Yogev. SPHINCS+C: compressing SPHINCS+ with (almost) no cost. In *44th IEEE Symposium on Security and Privacy, SP 2023, San Francisco, CA, USA, May 21-25, 2023*, pages 1435–1453. IEEE, 2023.

[7] Mehdi Abri and Jonathan Katz. Shorter hash-based signatures using forced pruning. Cryptology ePrint Archive, Paper 2025/2069, 2025. `https://eprint.iacr.org/2025/2069`.

[8] David McGrew, Michael Curcio, and Scott Fluhrer. Leighton-Micali Hash-Based Signatures. RFC 8554, 2019. `https://datatracker.ietf.org/doc/html/rfc8554`.
