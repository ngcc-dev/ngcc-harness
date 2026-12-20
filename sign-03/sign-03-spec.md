<!-- PDF page 1 -->

# \(\mathtt{CEDRUS}^{+}\mathtt{C}\): A Stateless Hash-based Signature Scheme

Siwei Sun, Zhen Qin, Fangyu Zheng, Zhiyu Zhang \
`siweisun.isaac@gmail.com`

29/06/2026

<!-- PDF page 2 -->

<!-- blank page -->

<!-- PDF page 3 -->

## Contents

**Chapter 1 Specification** 11

1.1 Notations and Preliminaries 11 \
1.1.1 Arrays, Byte Strings, and Integers 12 \
1.2 \(\mathtt{CEDRUS}^{+}\mathtt{C}\) Parameters 14 \
1.3 Cryptographic Functions 15 \
1.4 The \(\mathtt{CEDRUS}^{+}\mathtt{C}\) Hypertree 15 \
1.5 Address Scheme 18 \
1.6 The One-time Signature (OTS) Scheme 20 \
1.6.1 OTS Public Key Generation 21 \
1.6.2 OTS Signature Generation 22 \
1.6.3 Computing an OTS Public Key From a Signature 23 \
1.7 eXtended Merkle Signature Scheme (\(\mathtt{XMSS}\)) 24 \
1.7.1 Generating a Merkle Hash Tree 24 \
1.7.2 Generating an \(\mathtt{XMSS}\) Signature 25 \
1.7.3 Computing an \(\mathtt{XMSS}\) Public Key from a \(\mathtt{XMSS}\) Signature 26 \
1.8 The \(\mathtt{CEDRUS}^{+}\mathtt{C}\) Hypertree Signature 28 \
1.8.1 Hypertree Signature Generation 28 \
1.8.2 Hypertree Signature Verification 28 \
1.9 The \(\mathtt{FORS}^{+}\mathtt{C}\) Few-time Signature 29 \
1.9.1 Generating \(\mathtt{FORS}^{+}\mathtt{C}\) Secret Values 30 \
1.9.2 Computing the Nodes of a \(\mathtt{FORS}\) Tree 30 \
1.9.3 Generating a \(\mathtt{FORS}^{+}\mathtt{C}\) Signature 31 \
1.9.4 Computing a \(\mathtt{FORS}^{+}\mathtt{C}\) Public Key from a Signature 32 \
1.10 The \(\mathtt{CEDRUS}^{+}\mathtt{C}\) Signature Scheme 33 \
1.10.1 \(\mathtt{CEDRUS}^{+}\mathtt{C}\) Key Generation 33 \
1.10.2 \(\mathtt{CEDRUS}^{+}\mathtt{C}\) Signature Generation 34 \
1.10.3 Signature Verification 35 \
1.11 Parameter Sets and Instantiations 36

**Chapter 2 Design Rationale** 41

2.1 Notations and Preliminaries 41 \
2.2 The Inhomogeneous \(\mathtt{WOTS}^{\mathtt{C}}\) One-time Signature 42 \
2.3 The \(\mathtt{CEDRUS}^{+}\mathtt{C}\) Hypertree 43

**Chapter 3 Security Analysis** 45

3.1 Security Reduction 45 \
3.2 Concrete Security 45

<!-- PDF page 4 -->

**Chapter 4 Performance Analysis** 47

4.1 Theoretical Performance Analysis 47 \
4.2 Implementations and Benchmarks 48

**Chapter 5 Feature Overview** 51

5.1 Techniques for Improving the \(\mathtt{SPHINCS}^{+}\) Framework 51 \
5.2 Advantages and Limitations 51

**Bibliography** 52

<!-- PDF page 5 -->

## List of Figures

1.1 \(\mathtt{CEDRUS}^{+}\mathtt{C}\) hypertree 17 \
1.2 OTS hash address 18 \
1.3 OTS secret key generation address 18 \
1.4 OTS public key compression address 19 \
1.5 \(\mathtt{XMSS}\) tree hash address 19 \
1.6 FTS tree hash address 19 \
1.7 FTS public key compression address 20 \
1.8 \(\mathtt{FORS}\) secret key generation address 20 \
1.9 Root hash address 20 \
1.10 Inhomogeneous \(\mathtt{WOTS}^{\mathtt{C}}\) signature data format 22 \
1.11 \(\mathtt{XMSS}\) signature data format for the \(i\)-th layer 25 \
1.12 Hypertree signature data format 28 \
1.13 \(\mathtt{FORS}^{+}\mathtt{C}\) signature data format 29 \
1.14 \(\mathtt{CEDRUS}^{+}\mathtt{C}\) signature data format 34

<!-- PDF page 6 -->

<!-- blank page -->

<!-- PDF page 7 -->

## List of Tables

1.1 \(\mathtt{CEDRUS}^{+}\mathtt{C}\) parameter sets 38 \
1.2 Definition of the functions for \(\mathtt{CEDRUS}^{+}\mathtt{C}\)-160 and \(\mathtt{CEDRUS}^{+}\mathtt{C}\)-256 39 \
1.3 Definition of the functions for \(\mathtt{CEDRUS}^{+}\mathtt{C}\)-384 \(\mathtt{CEDRUS}^{+}\mathtt{C}\)-512 40

4.1 A theoretical analysis of the performance of the proposed signature algorithms 49 \
4.2 Benchmark results for the proposed signature algorithms 49

<!-- PDF page 8 -->

<!-- blank page -->

<!-- PDF page 9 -->

## List of Algorithms

1 \(\mathtt{toInt}(X, n)\) 12 \
2 \(\mathtt{toByte}(x, n)\) 13 \
3 \(\mathtt{chain}(\mathfrak{n}, i, s, \mathbf{PK}.\mathsf{seed}, \mathrm{ADRS})\) 21 \
4 \(\mathtt{pkGen}_{\mathtt{OTS}}(\mathbf{SK}.\mathsf{seed}, \mathbf{PK}.\mathsf{seed}, \mathrm{ADRS})\) 22 \
5 \(\mathtt{Sign}_{\mathtt{OTS}}(\mathfrak{n}, \mathbf{SK}.\mathsf{seed}, \mathbf{PK}.\mathsf{seed}, \mathrm{ADRS})\) 23 \
6 \(\mathtt{pkFromSig}_{\mathtt{OTS}}(\mathbf{SIG}_{\mathtt{OTS}}, M, \mathbf{PK}.\mathsf{seed}, \mathrm{ADRS})\) 24 \
7 \(\mathtt{xmssNode}(\mathbf{SK}.\mathsf{seed}, i, z, \mathbf{PK}.\mathsf{seed}, \mathrm{ADRS})\) 25 \
8 \(\mathtt{Sign}_{\mathtt{XMSS}}(M, \mathbf{SK}.\mathsf{seed}, \mathtt{idx}, \mathbf{PK}.\mathsf{seed}, \mathrm{ADRS})\) 26 \
9 \(\mathtt{pkFromSig}_{\mathtt{XMSS}}(\mathtt{idx}, \mathbf{SIG}_{\mathtt{XMSS}}, M, \mathbf{PK}.\mathsf{seed}, \mathrm{ADRS})\) 27 \
10 \(\mathtt{sign}_{\mathtt{HT}}(M, \mathbf{SK}.\mathsf{seed}, \mathbf{PK}.\mathsf{seed}, \mathtt{idxTree}, \mathtt{idxLeaf})\) 29 \
11 \(\mathtt{verify}_{\mathtt{HT}}(M, \mathbf{SIG}_{\mathtt{HT}}, \mathbf{PK}.\mathsf{seed}, \mathtt{idxTree}, \mathtt{idxLeaf}, \mathbf{PK}.\mathsf{root})\) 30 \
12 \(\mathtt{skGen}_{\mathtt{FTS}}(\mathbf{SK}.\mathsf{seed}, \mathbf{PK}.\mathsf{seed}, \mathrm{ADRS}, \mathtt{idx})\) 31 \
13 \(\mathtt{node}_{\mathtt{FORS}}(\mathbf{SK}.\mathsf{seed}, i, z, \mathbf{PK}.\mathsf{seed}, \mathrm{ADRS})\) 31 \
14 \(\mathtt{sign}_{\mathtt{FORS}}(\mathtt{ctr}_{\mathtt{FTS}}, \mathsf{md}, \mathbf{SK}.\mathsf{seed}, \mathbf{PK}.\mathsf{seed}, \mathrm{ADRS})\) 32 \
15 \(\mathtt{pkFromSig}_{\mathtt{FORS}}(\sigma_{\mathtt{FORS}}, \mathsf{md}, \mathbf{PK}.\mathsf{seed}, \mathrm{ADRS})\) 33 \
16 \(\mathtt{keyGen}_{\mathtt{SLH}}(\mathbf{SK}.\mathsf{seed}, \mathbf{SK}.\mathsf{prf}, \mathbf{PK}.\mathsf{seed})\) 34 \
17 \(\mathtt{signInternal}_{\mathtt{SLH}}(\mathsf{msg}, \mathbf{SK}, \mathtt{addrnd})\) 35 \
18 \(\mathtt{verifyInternal}_{\mathtt{SLH}}(\mathsf{msg}, \mathbf{SIG}, \mathbf{PK})\) 36

<!-- PDF page 10 -->

<!-- blank page -->

<!-- PDF page 11 -->

## Chapter 1

## Specification

This chapter specifies the stateless hash-based signature scheme CEDRUS<sup>+</sup>C, and provides instances meeting the security requirement made by the *Call for Proposals for the Next-generation Public-Key Cryptographic Algorithms* from the Institute of Commercial Cryptography Standards of China (NICCS) [1]. The call for proposal requires that the submitted algorithms should provide parameter sets achieving the following security levels:

- Category I: 128-bit classical security and 80-bit quantum security.
- Category II: 256-bit classical security and 128-bit quantum security.
- Category III: 512-bit classical security and 256-bit quantum security.

Parameter sets with 384-bit classical security and 192-bit quantum security is optional. In this chapter, we provides parameter sets for all the security levels listed above, including the optional one. Note that for category I, our parameter set achieves 160-bit classical security and 80-bit quantum security.

### 1.1 Notations and Preliminaries

For a finite set \(\mathbb{G}\), the number of elements in \(\mathbb{G}\) is denoted by \(\lvert \mathbb{G} \rvert\). We use \(\mathbb{Z}_+\) to denote the set of all positive integers and let \(\mathbb{N} = \mathbb{Z}_+ \cup \{0\}\). The set of real numbers is denoted by \(\mathbb{R}\). Let \(\mathbb{F}_2 = \{0, 1\}\) be the binary field and \(\mathbb{B} = \mathbb{F}_2^8\) be the set of all 8-bit strings (bytes). For a positive integer \(w\), \([w]\) is defined to be the set \(\{0, \cdots, w - 1\}\). The Cartesian product of two sets \(A\) and \(B\) is represented by \(A \times B\). For \(\mathbf{w} = (w_0, \cdots, w_{l-1}) \in \mathbb{Z}_+^l\), the set \([w_0] \times \cdots \times [w_{l-1}]\) is abbreviated as \(\prod_{j=0}^{l-1} [w_j]\). When \(w_0 = \cdots = w_{l-1} = w\), \(\prod_{j=0}^{l-1} [w_j] = [w]^l\). For \(i \in \mathbb{N}\) and \(m \in \mathbb{Z}_+\), \(\mathtt{toBin}(i, m)\) is the \(m\)-bit binary representation of \(i\). For example, \(\mathtt{toBin}(5, 8) = \mathtt{00000101}\). Let \(x\) be a binary string, \(\mathtt{Int}(x)\) denotes the unsigned integer it represents, \(\mathtt{leadingBits}(x, n)\) denotes the most significant \(n\) bits and \(\mathtt{trailingBits}(x, n)\) denotes the least significant \(n\) bits of \(x\).

To simplify the presentation, we introduce the helper function \(\mathtt{IntSeq}_{\mathbf{w}}(\cdot)\), which converts a binary string or an integer to a sequence of integers. Let \(\mathbf{w} = (w_0, \cdots, w_{v-1}) \in \mathbb{Z}_+^v\) and \(s\) be a \((\log_2 w_0 + \cdots + \log_2 w_{v-1})\)-bit binary string. Then, \(\mathtt{IntSeq}_{\mathbf{w}}(s) = (i_0, \cdots, i_{v-1})\), where \(i_t\) for \(0 \le t < v\) is the non-negative integer represented by the \(\log_2 w_t\)-bit substring formed by the \(((\sum_{j=0}^{t} \log_2 w_j) - \log_2 w_t)\)-th bit to \(((\sum_{j=0}^{t} \log_2 w_j) - 1)\)-th bit segment of \(s\). When the input is a non-negative integer \(k \in \{0, \cdots, 2^{\log_2 w_0 + \cdots + \log_2 w_{v-1}} - 1\}\), \(\mathtt{IntSeq}_{\mathbf{w}}(k)\) should be understood as \(\mathtt{IntSeq}_{\mathbf{w}}(\mathtt{toBin}(k, \log_2 w_0 + \cdots + \log_2 w_{v-1}))\).

<!-- PDF page 12 -->

**Example 1.** Let \(s = \mathtt{101011}\) be a 6-bit binary string, \(k = 27\) be an integer whose binary representation is \(\mathtt{11011}\), and \(\mathbf{w} = (4, 8, 2)\). Then, \(\mathtt{IntSeq}_{\mathbf{w}}(s) = (2, 5, 1)\), and \(\mathtt{IntSeq}_{\mathbf{w}}(k) = \mathtt{IntSeq}_{\mathbf{w}}(\mathtt{toBin}(k, 6)) = \mathtt{IntSeq}_{\mathbf{w}}(\mathtt{011011}) = (1, 5, 1)\).

For \(a \in \mathbb{N}\) and \(b \in \mathbb{Z}_+\), \(a \bmod b\) denotes the integer \(i\) in \(\{0, \cdots, b - 1\}\) such that \(a - i\) is divisible by \(b\). In addition, \(a \operatorname{quo} b\) denotes the integer \(j = \frac{a-i}{b}\).

Let \(l\), \(w_0\), \(\cdots\), \(w_{l-1}\) be positive integers. For \(s \in [1 + \sum_{j=0}^{l-1} (w_j - 1)]\), we define \(\mathcal{C}_s(\prod_{j=0}^{l-1} [w_j])\) to be the set \(\left\{ (v_0, \cdots, v_{l-1}) \in \prod_{j=0}^{l-1} [w_j] : \sum_{j=0}^{l-1} v_j = s \right\}\).

For positive integers \(t\) and \(k\) with \(k \le t\), we define \(\binom{[t]}{k}\) to be the set

\[
\{(y_0, \cdots, y_{k-1}) : y_0 < \cdots < y_{k-1}, y_j \in [t], j \in [k]\}. \tag{1.1}
\]

We regard \(\binom{[t]}{k}\) to be the set of all \(k\)-element subsets of \([t]\) when necessary.

#### 1.1.1 Arrays, Byte Strings, and Integers

If \(X\) is a byte string of length \(n\), then \(X[i]\) for \(i \in \{0, \cdots, n - 1\}\) will refer to the \(i\)-th element in the string \(X\). If \(X\) is an array of \(m\) \(n\)-byte strings, then \(X[i]\) for \(i \in \{0, \cdots, m - 1\}\) will refer to the \(i\)-th \(n\)-byte string in \(X\), and \(X\) will refer to the \(m \cdot n\)-byte string \(X[0] \parallel X[1] \parallel \cdots \parallel X[m - 1]\). A byte string may be interpreted as the big-endian representation of an integer. In such cases, a byte string \(X\) of length \(n\) is converted to the integer

\[
X[0] \cdot 256^{n-1} + X[1] \cdot 256^{n-2} + \cdots + X[n - 2] \cdot 256 + X[n - 1]. \tag{1.2}
\]

Similarly, an integer \(x\) may be converted to a byte string of length \(n\) by finding coefficients \(x_0\), \(x_1\), \(\cdots\), \(x_{n-1} \in \{0, \cdots, 255\}\) such that

\[
x = x_0 \cdot 256^{n-1} + x_1 \cdot 256^{n-2} + \cdots + x_{n-2} \cdot 256 + x_{n-1} \tag{1.3}
\]

and then setting the byte string to be \(x_0 \parallel \cdots \parallel x_{n-1}\). Algorithm 1 is a function that converts a byte string \(X\) of length \(n\) to an integer, and Algorithm 2 is a function that converts an integer \(x\) to a byte string of length \(n\).

**Algorithm 1** \(\mathtt{toInt}(X, n)\)

**Input:** An \(n\)-byte string \(X\) \
**Output:** Integer value of \(X\) \
1 \(total \leftarrow 0\) \
2 **for** \(i\) from 0 to \(n - 1\) **do** \
3 &emsp;\(total \leftarrow 256 \cdot total + X[i]\) \
4 **return** \(total\)

<!-- PDF page 13 -->

**Algorithm 2** \(\mathtt{toByte}(x, n)\)

**Input:** In integers \(x\) and \(n\) \
**Output:** An array of \(n\) bytes containing binary representation of \(x\) in big-endian byte-order \
1 \(total \leftarrow x\) \
2 **for** \(i\) from 0 to \(n - 1\) **do** \
3 &emsp;\(S[n - 1 - i] \leftarrow total \bmod 256\) \
4 &emsp;\(total \leftarrow (total \gg 8)\) \
5 **return** \(S\)

<!-- PDF page 14 -->

### 1.2 CEDRUS<sup>+</sup>C Parameters

In our design, the following parameters are used.

- \(n\): The security strength of the signature is \(8n\)-bit with respect to classical attacks. The size of a node of an XMSS tree is \(n\)-byte. The node of a hash chain is \(n\)-byte. The size of a node of a PORS tree is \(n\)-byte.
- \(\mathtt{len}\): The hash-chain based one-time signature contains \(\mathtt{len}\) chains.
- \(\mathbf{w} = (w_0, \cdots, w_{\mathtt{len}-1})\): The generalized Winternitz parameter. For \(0 \le i < \mathtt{len}\), the \(i\)-th chain of the one-time signature has \(w_i\) nodes, indexed by \(\{0, \cdots, w_i - 1\}\).
- \(z_b\): When we sign the root node of an XMSS tree or a FORS tree with a one-time signature scheme, we need to repeatedly hash the node with a hash function until the highest \(z_b\)-bit segment of the output is \(0^{z_b}\).
- \(n_{\mathtt{ctr}}^{\mathtt{OTS}}\): The size of the counter stored in the signature of an OTS in bytes. Currently, we set \(n_{\mathtt{ctr}}^{\mathtt{OTS}} = 4\).
- \(a\): There are \(k\) subtrees for the FORS<sup>+</sup>C few-time signature with height \(a\).
- \(a'\): There are one subtree for the FORS<sup>+</sup>C few-time signature with height \(a'\) (This subtree will be pruned).
- \(k\): There are \(k\) subtrees for the FORS<sup>+</sup>C few-time signature with height \(a\).
- \(n_{\mathtt{ctr}}^{\mathtt{FTS}}\): The FORS<sup>+</sup>C signature contains a \(n_{\mathtt{ctr}}^{\mathtt{FTS}}\)-byte counter. Currently we set \(n_{\mathtt{ctr}}^{\mathtt{FTS}} = 4\).
- \(d\): There are \(d\) layers of XMSS trees in the virtual hypertree.
- \(h\): The total height of the virtual hypertree is \(h\).

When the above parameters are given, we can determine the values of the following parameters.

- \(\mathbf{h} = (h_0, \cdots, h_{d-1})\): The height of the XMSS tree in layer \(i\) of the virtual hypertree is \(h_i\), and \(h_0 + \cdots + h_{d-1} = h\).
- \(m\): To sign a message \(\mathsf{msg}\), we first hash it to an \(m\)-byte digest with

\[
m = \left\lceil \frac{a'}{8} \right\rceil + \left\lceil \frac{k \cdot a}{8} \right\rceil + \left\lceil \frac{h - h_0}{8} \right\rceil + \left\lceil \frac{h_0}{8} \right\rceil .
\]

<!-- PDF page 15 -->

### 1.3 Cryptographic Functions

We employ the following functions in our design:

\[
\begin{cases}
\mathbf{F} : \mathbb{B}^n \times \mathbb{B}^{32} \times \mathbb{B}^n \to \mathbb{B}^n \\
\mathbf{H} : \mathbb{B}^n \times \mathbb{B}^{32} \times \mathbb{B}^{2n} \to \mathbb{B}^n \\
\mathbf{H}_{\mathtt{Root}} : \mathbb{B}^n \times \mathbb{B}^{32} \times \mathbb{B}^n \to \mathbb{B}^n \\
\mathbf{T}_l : \mathbb{B}^n \times \mathbb{B}^{32} \times \mathbb{B}^{l \cdot n} \to \mathbb{B}^n, \quad l \in \{\mathtt{len}, k\} \\
\mathbf{PRF}_{\mathtt{MSG}} : \mathbb{B}^n \times \mathbb{B}^n \times \mathbb{B}^* \to \mathbb{B}^n \\
\mathbf{H}_{\mathtt{MSG}} : \mathbb{B}^n \times \mathbb{B}^n \times \mathbb{B}^n \times \mathbb{B}^* \times \mathbb{B}^{n_{\mathtt{ctr}}^{\mathtt{FTS}}} \to \mathbb{B}^m \\
\mathbf{PRF} : \mathbb{B}^n \times \mathbb{B}^n \times \mathbb{B}^{32} \to \mathbb{B}^n
\end{cases}
\quad . \tag{1.4}
\]

\(\mathbf{F}\) is used to compute the nodes in the hash chains corresponding to the one-time signatures (see Line 5 of Algorithm 3) and the leaves of the FORS trees (see Line 5 of Algorithm 13). \(\mathbf{H}\) is used to compute the non-leaf nodes of XMSS trees and FORS trees (see Line 11 of Algorithm 7 and Line 11 of Algorithm 13). \(\mathbf{T}_{\mathtt{len}}\) is used to compute the compression value of the end nodes of the hash chains for a one-time signature (see Line 13 of Algorithm 4), which is also a leaf node of an XMSS tree (see Line 4 of Algorithm 7). \(\mathbf{T}_k\) is used to compute the compression value of the roots of the subtrees of the FORS tree (see Line 13 of Algorithm 4). \(\mathbf{H}_{\mathtt{MSG}}\) is used to compute a digest for a massage during the randomized Hash-and-Sign paradigm (see Line 5 of Algorithm 17). \(\mathbf{PRF}_{\mathtt{MSG}}\) is used to compute a random input value for \(\mathbf{H}_{\mathtt{MSG}}\) (see Line 3 of Algorithm 17). \(\mathbf{PRF}\) is used to generate the secret preimages of the one-time signature (see Line 7 of Algorithm 4) and the secret preimages of the FORS<sup>+</sup>C few-time signature (see Line 5 of Algorithm 12). \(\mathbf{F}\), \(\mathbf{H}\), \(\mathbf{T}_l\), and \(\mathbf{PRF}\) take a 32-byte data structure called address (the format of the address is specified in Section 1.5).

### 1.4 The CEDRUS<sup>+</sup>C Hypertree

The CEDRUS<sup>+</sup>C signature scheme can be described by a virtual hypertree as shown in Figure 1.1. The hypertree contains \(d\) layers. Layer 0 is the bottom layer and layer \(d - 1\) is the top layer. In each layer there are certain number of perfect binary trees with the same height called XMSS trees. Let \(h = h_0 + \cdots + h_{d-1}\) be the total height of the hypertree. In layer 0, there are \(2^{h-h_0}\) XMSS trees with height \(h_0\). In layer \(i\), there are \(2^{h-\sum_{u=0}^{i} h_u}\) XMSS trees with height \(h_i\). In layer \(d - 1\) (the top layer), there are exactly one XMSS tree with height \(h_{d-1}\). Each XMSS tree with height \(h_i\) has \(2^{h_i}\) leaves. Each leaf node corresponds to an instance of a one-time signature. Each leaf node in the bottom layer is associated with a FORS tree, and thus there are \(2^h\) FORS trees. Each FORS tree contains \(k\) subtrees with height \(a\). In the hypertree, each XMSS tree in layer \(i\) is associated with a leaf node of an XMSS tree in layer \(i + 1\). Specifically, for \(0 \le i < d - 1\), the \(j\)-th XMSS tree \(\Phi_j^{(i)}\) in layer \(i\) is associated with the \((j \bmod 2^{h_{i+1}})\)-th leaf node of the \((j \operatorname{quo} 2^{h_{i+1}})\)-th XMSS tree in layer \(i+1\).

The secret key of CEDRUS<sup>+</sup>C is \((\mathbf{SK}.\mathtt{seed}, \mathbf{SK}.\mathtt{prf}, \mathbf{PK}.\mathtt{root}, \mathbf{PK}.\mathtt{seed}) \in \mathbb{B}^n \times \mathbb{B}^n \times \mathbb{B}^n \times \mathbb{B}^n\), and the public key is \((\mathbf{PK}.\mathtt{root}, \mathbf{PK}.\mathtt{seed}) \in \mathbb{B}^n \times \mathbb{B}^n\), where \(\mathbf{SK}.\mathtt{seed}\) and \(\mathbf{SK}.\mathtt{prf}\) are private, \(\mathbf{PK}.\mathtt{root}\) is the root of the XMSS tree in the top layer, and \(\mathbf{PK}.\mathtt{seed}\) is public. To sign a message \(\mathsf{msg} \in \mathbb{F}_2^*\), we first compute \(\mathbf{R} = \mathbf{PRF}_{\mathtt{MSG}}(\mathbf{SK}.\mathtt{prf}, \mathtt{optRand}, \mathsf{msg})\). Then, repeatedly call

\[
\mathtt{digest} = \mathbf{H}_{\mathtt{MSG}}(\mathbf{R}, \mathbf{PK}.\mathtt{seed}, \mathbf{PK}.\mathtt{root}, \mathsf{msg}, \mathtt{ctr})
\]

<!-- PDF page 16 -->

to find a counter \(\mathtt{ctr}\) such that a specific \(a'\)-bit segment of the \(\lceil \frac{a'}{8} \rceil\) leading bytes of \(\mathtt{digest}\) is \(0^{a'}\), where where \(\mathtt{optRand}\) is \(\mathbf{PK}.\mathtt{seed}\) or a fresh random value. For the former case, CEDRUS<sup>+</sup>C is a deterministic signature. Then, we divide the \(m\)-byte \(\mathtt{digest}\) into 4 segments. The size of the 0th segment is \(\lceil \frac{a'}{8} \rceil\)-byte, The size of the 1st segment is \(\lceil \frac{k \cdot a}{8} \rceil\)-byte, the size of the 2nd segment is \(\lceil \frac{h - h_0}{8} \rceil\)-byte, and the size of the 3rd segment is \(\lceil \frac{h_0}{8} \rceil\)-byte. The 2nd segment is used to select one XMSS tree in the bottom layer, and the 3rd segment is used to select one leaf of the selected XMSS tree. Let \(\mathsf{md}\) be the 1st segment. Let the selected leaf node be the \(\mathtt{idxLeaf}\)-th leaf of the \(\mathtt{idxTree}\)-th XMSS tree in the bottom layer. Denote the \(j\)-th XMSS tree in layer \(i\) by \(\Phi_j^{(i)}\). We first sign \(\mathsf{md}\) with the FORS<sup>+</sup>C instance associated with the \(t_0\)-th leaf of the XMSS tree \(\Phi_{j_0}^{(0)}\), where \(j_0 = \mathtt{idxTree}\)，\(t_0 = \mathtt{idxLeaf}\). Next, we sign the public key of the FORS<sup>+</sup>C instance with the OTS corresponding to the \(t_0\)-th leaf node of \(\Phi_{j_0}^{(0)}\). Then, we sign the root of \(\Phi_{j_0}^{(0)}\) with the OTS corresponding to the \(t_1\)-th leaf node of \(\Phi_{j_1}^{(1)}\), \(\cdots\), and sign the root of \(\Phi_{j_{d-3}}^{(d-3)}\) with the OTS corresponding to the \(t_{d-2}\)-th leaf node of \(\Phi_{j_{d-2}}^{(d-2)}\). Finally, we sign the root of \(\Phi_{j_{d-2}}^{(d-2)}\) with the OTS corresponding to the \(t_{d-1}\)-th leaf node of \(\Phi_{j_{d-1}}^{(d-1)}\), where \(j_{k+1} = j_k \operatorname{quo} 2^{h_{k+1}}\), and \(t_{k+1} = j_k \bmod 2^{h_{k+1}}\) \((0 \le k < d)\).

<!-- PDF page 17 -->

**Figure 1.1:** CEDRUS<sup>+</sup>C hypertree

> **[Figure description]** Hypertree diagram with three XMSS layers stacked vertically (Layer 2 at the top, Layer 1 in the middle, Layer 0 at the bottom), separated by two horizontal dashed lines, with a FORS structure below Layer 0. Labels: "Layer 2" (right of the top tree), "Layer 1" (right of the middle tree), "Layer 0" (left of the bottom tree), "OTS" (three times, one beside each OTS block), "FORS" (left of the FORS structure), "Subtree 0", "Subtree 1", "Subtree \(k - 1\)" and "\(\cdots\)" between Subtree 1 and Subtree \(k - 1\).
>
> - Layer 2: one perfect binary tree of height 3 (1 root, 2, 4 and 8 leaf nodes, drawn as gray circles). The third leaf from the left is joined by a dashed vertical line down to an OTS block.
> - OTS block under Layer 2: five vertical chains of 4 black nodes each, connected by vertical lines; the middle (third) chain is connected upward to the selected leaf by a dashed line and downward by a dashed line to the root of the Layer 1 tree (crossing the dashed horizontal line).
> - Layer 1: one perfect binary tree of height 4 (16 gray leaves). The thirteenth leaf from the left is joined by a dashed vertical line to an OTS block (five chains of 4 black nodes), which is joined by a dashed line to the root of the Layer 0 tree.
> - Layer 0: one perfect binary tree of height 4 (16 gray leaves). The ninth leaf from the left is joined by a dashed vertical line to an OTS block (five chains of 4 black nodes), which is joined by a dashed line to the root (white circle) of the FORS structure.
> - FORS: a small white root node (connected by the dashed line from the middle chain of the Layer 0 OTS block) with three solid edges to the roots of three subtrees, drawn left to right and labelled "Subtree \(0\)", "Subtree \(1\)" and "Subtree \(k - 1\)" (each label sits to the left of its subtree root; "\(\cdots\)" is printed between Subtree 1 and Subtree \(k - 1\)). Each subtree is a perfect binary tree of white nodes with 4 levels (1 root, 2, 4 and 8 leaf nodes, i.e. height 3). Below each of the 8 leaves of each subtree there is one blue-filled node, joined to the leaf above it by an upward-pointing arrow (blue node -> leaf), giving 8 blue nodes per drawn subtree and 24 in total.

<!-- PDF page 18 -->

### 1.5 Address Scheme

The functions \(\mathbf{F}\), \(\mathbf{H}\), \(\mathbf{H}_{\mathtt{Root}}\), \(\mathbf{PRF}\) and \(\mathbf{T}_l\) for \(l \in \{\mathtt{len}, k\}\) described in Section 1.3 take a 32-byte address ADRS as input. An ADRS consists of public values indicating the position of the data element within the virtual hypertree being computed by the functions. A different ADRS value is used for each call to each function. The structure of an ADRS conforms to word boundaries, with each word being 4 bytes long and the values of the data fields in ADRS are encoded as unsigned integers. There are 8 different types of addresses. These 8 types of ADRS share 3 common fields, including `layerAddr`, `treeAddr` and `addrType`. \(\mathtt{layerAddr} \in \{0, \cdots, d - 1\}\) takes 4 bytes, encoding the layer number of the data element being computed, with 0th layer being the bottom layer and \((d - 1)\)-th layer being the top layer. `treeAddr` takes 12 bytes which indicates the index of the XMSS tree in a specific layer. If \(\mathtt{layerAddr} = i\) for an address data structure, then the range of its `treeAddr` is \(\{0, 1, \cdots, 2^{h-\sum_{j=0}^{i} h_j} - 1\}\). `addrType` takes 4 bytes, indicating the type of the address, whose range is \(\{\mathtt{OTS\_HASH} = \mathtt{0x00}, \mathtt{OTS\_PK} = \mathtt{0x01}, \mathtt{XMSS\_TREE} = \mathtt{0x02}, \mathtt{FORS\_TREE} = \mathtt{0x03}, \mathtt{FORS\_ROOT} = \mathtt{0x04}, \mathtt{OTS\_PRF} = \mathtt{0x05}, \mathtt{FTS\_PRF} = \mathtt{0x06}, \mathtt{ROOT\_HASH} = \mathtt{0x07}\}\), where \(\mathtt{OTS\_HASH} = \mathtt{0x00}\) corresponds to an OTS hash address (see Figure 1.2), \(\mathtt{OTS\_PRF} = \mathtt{0x05}\) corresponds to an OTS secret key generation address (see Figure 1.3), \(\mathtt{OTS\_PK} = \mathtt{0x01}\) corresponds to an OTS public key compression address (see Figure 1.4), \(\mathtt{XMSS\_TREE} = \mathtt{0x02}\) corresponds to an XMSS tree hash address (see Figure 1.5), \(\mathtt{FORS\_TREE} = \mathtt{0x03}\) corresponds to an FTS tree hash address (see Figure 1.6), \(\mathtt{FTS\_ROOT} = \mathtt{0x04}\) corresponds to an FTS public key compression address (see Figure 1.7), \(\mathtt{FTS\_PRF} = \mathtt{0x06}\) corresponds to an FTS secret key generation address (see Figure 1.8), and \(\mathtt{ROOT\_HASH} = \mathtt{0x07}\) corresponds to a root hash address (see Figure 1.9).

**Figure 1.2:** OTS hash address

> **[Figure description]** Address layout (32 bytes = 8 words of 4 bytes) drawn as two rows of boxes. Row 1 has two boxes: `layerAddr` (left, same width as the first box of row 2) and `treeAddr` (wide, spanning the three right-hand boxes of row 2). Row 2 has four boxes, left to right, placed directly under the row-1 boxes.
>
> | Row | Box (left to right) | Bytes | Width |
> |---|---|---|---|
> | 1 | `layerAddr` | 0-3 | 4 bytes |
> | 1 | `treeAddr` | 4-15 | 12 bytes |
> | 2 | `addrType = 0x00` | 16-19 | 4 bytes |
> | 2 | `keyPairAddr` | 20-23 | 4 bytes |
> | 2 | `chainAddr` | 24-27 | 4 bytes |
> | 2 | `hashAddr` | 28-31 | 4 bytes |

As shown in Figure 1.2, \(\mathtt{addrType} = \mathtt{OTS\_HASH} = \mathtt{0x00}\) for an OTS hash address. An OTS hash address is used as input to \(\mathbf{F}\) for computing the hash chains of OTS signatures (see Line 1 and Line 5 of Algorithm 3). Let \(\mathtt{layerAddr} = i\). The value of `keyPairAddr` indicates the index of the leaf of an XMSS tree with which the OTS instance concerned is associated, and its range is \(\{0, 1, \cdots, 2^{h_i} - 1\}\). The value of `chainAddr` determines the index of the hash chain being computed, whose range is \(\{0, 1, \cdots, \mathtt{len} - 1\}\). Let \(\mathtt{chainAddr} = j\). `hashAddr` indicated the relative position of a node being computed within a specific hash chain, whose range is \(\{0, 1, \cdots, w_j - 2\}\).

**Figure 1.3:** OTS secret key generation address

> **[Figure description]** Address layout (32 bytes = 8 words of 4 bytes) drawn as two rows of boxes. Row 1 has two boxes: `layerAddr` (left, same width as the first box of row 2) and `treeAddr` (wide, spanning the three right-hand boxes of row 2). Row 2 has four boxes, left to right, placed directly under the row-1 boxes.
>
> | Row | Box (left to right) | Bytes | Width |
> |---|---|---|---|
> | 1 | `layerAddr` | 0-3 | 4 bytes |
> | 1 | `treeAddr` | 4-15 | 12 bytes |
> | 2 | `addrType = 0x05` | 16-19 | 4 bytes |
> | 2 | `keyPairAddr` | 20-23 | 4 bytes |
> | 2 | `chainAddr` | 24-27 | 4 bytes |
> | 2 | `hashAddr = 0` | 28-31 | 4 bytes |

As shown in Figure 1.3, \(\mathtt{addrType} = \mathtt{OTS\_PRF} = \mathtt{0x05}\) for an OTS secret key generation address. \(\mathbf{PRF}\) takes an OTS secret key generation address as input when computing the array of secret preimage elements of an OTS instance based on the secret seed \(\mathbf{SK}.\mathtt{seed}\) of the CEDRUS<sup>+</sup>C secret key (see Line 3 and Line 7 of Algorithm 4). Let \(\mathtt{layerAddr} = i\). For

<!-- PDF page 19 -->

an OTS secret key generation address, the value of `keyPairAddr` indicates the index of the leaf of an `XMSS` tree with which the OTS instance concerned is associated, whose range is \(\{0, 1, \cdots, 2^{h_i} - 1\}\). The value of `chainAddr` determines the index of the hash chain being computed, whose range is \(\{0, 1, \cdots, \mathtt{len} - 1\}\). The value of `hashAddr` is always set to 0 for an OTS secret key generation address.

**Figure 1.4:** OTS public key compression address

> **[Figure description]** Address layout (32 bytes = 8 words of 4 bytes) drawn as two rows of boxes. Row 1 has two boxes: `layerAddr` (left, same width as the first box of row 2) and `treeAddr` (wide, spanning the three right-hand boxes of row 2). Row 2 has four boxes, left to right, placed directly under the row-1 boxes.
>
> | Row | Box (left to right) | Bytes | Width |
> |---|---|---|---|
> | 1 | `layerAddr` | 0-3 | 4 bytes |
> | 1 | `treeAddr` | 4-15 | 12 bytes |
> | 2 | `addrType = 0x01` | 16-19 | 4 bytes |
> | 2 | `keyPairAddr` | 20-23 | 4 bytes |
> | 2 | \(padding = 0\) (one wide box spanning the last two word columns) | 24-31 | 8 bytes |

As shown in Figure 1.4, `addrType` = `OTS_PK` = `0x01` for an OTS public key compression address. \(\mathbf{T}_{\mathtt{len}}\) takes an OTS public key compression address as input when compressing the end nodes of the hash chains of an OTS instance to an \(n\)-byte value, which corresponds to a leaf of an `XMSS` tree (see Line 11 and Line 13 of Algorithm 4). Let `layerAddr` = \(i\). For an OTS public key compression address, the value of `keyPairAddr` indicates the index of the leaf of an `XMSS` tree with which the OTS instance concerned is associated, whose range is \(\{0, 1, \cdots, 2^{h_i} - 1\}\). The last 8 bytes of the address ADRS are set to 0.

**Figure 1.5:** `XMSS` tree hash address

> **[Figure description]** Address layout (32 bytes = 8 words of 4 bytes) drawn as two rows of boxes. Row 1 has two boxes: `layerAddr` (left, same width as the first box of row 2) and `treeAddr` (wide, spanning the three right-hand boxes of row 2). Row 2 has four boxes, left to right, placed directly under the row-1 boxes.
>
> | Row | Box (left to right) | Bytes | Width |
> |---|---|---|---|
> | 1 | `layerAddr` | 0-3 | 4 bytes |
> | 1 | `treeAddr` | 4-15 | 12 bytes |
> | 2 | `addrType = 0x02` | 16-19 | 4 bytes |
> | 2 | \(padding = 0\) | 20-23 | 4 bytes |
> | 2 | `treeHeight` | 24-27 | 4 bytes |
> | 2 | `treeIndex` | 28-31 | 4 bytes |

As shown in Figure 1.5, `addrType` = `XMSS_TREE` = `0x02` for an `XMSS` tree hash address. To construct the `XMSS` trees in the `CEDRUS`<sup>+</sup>`C` hypertree, \(\mathbf{H}\) takes an `XMSS` tree hash address as input (see Line 8 and Line 11 of Algorithm 7). Let `layerAddr` = \(i\). For an `XMSS` tree hash address, the value of `treeHeight` indicates the height of the nodes being computed by \(\mathbf{H}\) within an `XMSS` tree, whose range is \(\{1, \cdots, h_i\}\). The height of the root node is \(h_i\). The nodes with height 0 (i.e., the leaves) are not computed by \(\mathbf{H}\). Instead, they are computed with \(\mathbf{F}\). The value of `treeIndex` determines the position of the node being computed within the \(\hbar\)-th level (formed by the nodes with height \(\hbar\)) of an `XMSS` tree, whose range is \(\{0, \cdots, 2^{h_i - \hbar}\}\).

**Figure 1.6:** FTS tree hash address

> **[Figure description]** Address layout (32 bytes = 8 words of 4 bytes) drawn as two rows of boxes. Row 1 has two boxes: `layerAddr` (left, same width as the first box of row 2) and `treeAddr` (wide, spanning the three right-hand boxes of row 2). Row 2 has four boxes, left to right, placed directly under the row-1 boxes.
>
> | Row | Box (left to right) | Bytes | Width |
> |---|---|---|---|
> | 1 | `layerAddr` | 0-3 | 4 bytes |
> | 1 | `treeAddr` | 4-15 | 12 bytes |
> | 2 | `addrType = 0x03` | 16-19 | 4 bytes |
> | 2 | `keyPairAddr` | 20-23 | 4 bytes |
> | 2 | `treeHeight` | 24-27 | 4 bytes |
> | 2 | `treeIndex` | 28-31 | 4 bytes |

As shown in Figure 1.6, `addrType` = `FTS_TREE` = `0x03` for an `FORS` tree hash address. \(\mathbf{H}\) or \(\mathbf{F}\) takes an `FORS` tree hash address as input to compute the nodes of an FTS tree, where \(\mathbf{H}\) is used to compute the interior nodes and \(\mathbf{F}\) is used to compute the leaf nodes (see Algorithm 13). For an `FORS` tree hash address, `layerAddr` = 0, `treeAddr` \(\in \{0, \cdots, 2^{h - h_0} - 1\}\), and the value of `keyPairAddr` indicates the index of the leaf of an `XMSS` tree with which the FTS instance concerned is associated, whose range is \(\{0, 1, \cdots, 2^{h_0} - 1\}\). The value of `treeHeight` indicates the height of the node being computed within an `FORS` tree, whose

<!-- PDF page 20 -->

range is \(\{0, \cdots, a\}\). Note that the height of the root node is \(a\) and the nodes with height 0 are leaf nodes. Let `treeHeight` = \(z\). The value of `treeIndex` indicates the position of the node being computed within a specific level, whose range is \(\{0, \cdots, k \cdot 2^{a - z} - 1\}\).

**Figure 1.7:** FTS public key compression address

> **[Figure description]** Address layout (32 bytes = 8 words of 4 bytes) drawn as two rows of boxes. Row 1 has two boxes: `layerAddr` (left, same width as the first box of row 2) and `treeAddr` (wide, spanning the three right-hand boxes of row 2). Row 2 has four boxes, left to right, placed directly under the row-1 boxes.
>
> | Row | Box (left to right) | Bytes | Width |
> |---|---|---|---|
> | 1 | `layerAddr` | 0-3 | 4 bytes |
> | 1 | `treeAddr` | 4-15 | 12 bytes |
> | 2 | `addrType = 0x04` | 16-19 | 4 bytes |
> | 2 | `keyPairAddr` | 20-23 | 4 bytes |
> | 2 | \(padding = 0\) (one wide box spanning the last two word columns) | 24-31 | 8 bytes |

As shown in Figure 1.7, `addrType` = `FORS_ROOT` = `0x04` for an `FORS` public key compression address. \(\mathbf{T}_k\) takes an `FORS` public key compression address as input to compute the root of an `FORS` instance (see Line 21 of Algorithm 15). For an `FORS` public key compression address, `layerAddr` = 0, `treeAddr` \(\in \{0, \cdots, 2^{h - h_0}\}\), and `treeHeight` = 0. The value of `keyPairAddr` indicates the index of the leaf of an `XMSS` tree with which the FTS instance concerned is associated, whose range is \(\{0, 1, \cdots, 2^{h_0} - 1\}\).

**Figure 1.8:** `FORS` secret key generation address

> **[Figure description]** Address layout (32 bytes = 8 words of 4 bytes) drawn as two rows of boxes. Row 1 has two boxes: `layerAddr` (left, same width as the first box of row 2) and `treeAddr` (wide, spanning the three right-hand boxes of row 2). Row 2 has four boxes, left to right, placed directly under the row-1 boxes.
>
> | Row | Box (left to right) | Bytes | Width |
> |---|---|---|---|
> | 1 | `layerAddr` | 0-3 | 4 bytes |
> | 1 | `treeAddr` | 4-15 | 12 bytes |
> | 2 | `addrType = 0x06` | 16-19 | 4 bytes |
> | 2 | `keyPairAddr` | 20-23 | 4 bytes |
> | 2 | `treeHeight = 0` | 24-27 | 4 bytes |
> | 2 | `treeIndex` | 28-31 | 4 bytes |

As shown in Figure 1.8, `addrType` = `FTS_PRF` = `0x06` for an `FORS` secret key generation address. \(\mathbf{PRF}\) takes an `FORS` secret key generation address as input to compute the secret values of an `FORS` instance (see Line 5 of Algorithm 12). For an `FORS` secret key generation address, `layerAddr` = 0, `treeAddr` \(\in \{0, \cdots, 2^{h - h_0} - 1\}\), and `treeHeight` = 0. The value of `keyPairAddr` indicates the index of the leaf of an `XMSS` tree with which the FTS instance concerned is associated, whose range is \(\{0, 1, \cdots, 2^{h_0} - 1\}\). The value of `treeIndex` indicates the index of the secret value being computed, whose range is \(\{0, \cdots, k \cdot 2^{a} - 1\}\).

**Figure 1.9:** Root hash address

> **[Figure description]** Address layout (32 bytes = 8 words of 4 bytes) drawn as two rows of boxes. Row 1 has two boxes: `layerAddr` (left, same width as the first box of row 2) and `treeAddr` (wide, spanning the three right-hand boxes of row 2). Row 2 has four boxes, left to right, placed directly under the row-1 boxes.
>
> | Row | Box (left to right) | Bytes | Width |
> |---|---|---|---|
> | 1 | `layerAddr` | 0-3 | 4 bytes |
> | 1 | `treeAddr` | 4-15 | 12 bytes |
> | 2 | `addrType = 0x07` | 16-19 | 4 bytes |
> | 2 | `keyPairAddr` | 20-23 | 4 bytes |
> | 2 | `counter` | 24-27 | 4 bytes |
> | 2 | \(padding = 0\) | 28-31 | 4 bytes |

As shown in Figure 1.9, `addrType` = `ROOT_HASH` = `0x07` for a root hash address. \(\mathbf{H}_{\mathtt{Root}}\) takes a root hash address as input when computing a digest of the root of an `XMSS` tree or FTS tree during the signing operation of a one-time signature. Let `layerAddr` = \(i\). For a root hash address, the value of `keyPairAddr` indicates the index of the leaf of a `XMSS` tree with which the OTS instance concerned is associated, whose range is \(\{0, 1, \cdots, 2^{h_i} - 1\}\). `counter` is initialized to 0 and incremented when \(\mathbf{H}_{\mathtt{Root}}\) is repeatedly applied.

## 1.6 The One-time Signature (OTS) Scheme

This section presents the inhomogeneous `WOTS`<sup>`C`</sup> one-time signature scheme, which is an inhomogeneous variant [2] of `WOTS`<sup>`C`</sup> [3]. Inhomogeneous `WOTS`<sup>`C`</sup> uses four parameters, including

<!-- PDF page 21 -->

\(n\), \(z_b\), `len`, and \(\mathbf{w} = (w_0, \cdots, w_{\mathtt{len}-1})\). The security parameter \(n\) is the length in bytes of the messages that may be signed as well as the length of the private key elements, public key elements, and signature elements. The third parameter `len` indicates the number of hash chains as well as the number of \(n\)-byte private key elements in the inhomogeneous `WOTS`<sup>`C`</sup>. \(\mathbf{w} = (w_0, \cdots, w_{\mathtt{len}-1})\) is the generalized Winternitz parameter, indicating that there are \(w_j\) nodes in the \(j\)-th hash chain. When we sign the root of an `XMSS` or `PORS` tree with inhomogeneous `WOTS`<sup>`C`</sup>, we need to repeatedly hash the root with a hash function until the highest \(z_b\)-bit segment of the output is \(0^{z_b}\) and for the string \(\mathbf{y} \in \mathbb{F}_2^{8n - z_b}\) formed by the least significant \(8n - z_b\) bits of the output,

\[
\mathbf{x} = (x_0, \cdots, x_{\mathtt{len}-1}) = \mathtt{IntSeq}_{\mathbf{w}}(\mathbf{y}) \in \mathcal{C}_{\mathsf{s}} \left( \prod_{j=0}^{l-1} [w_j] \right),
\]

where \(\mathsf{s} = \left\lfloor \frac{(w_0 - 1) + \cdots + (w_{\mathtt{len}-1} - 1)}{2} \right\rfloor\) and \(\log_2 w_0 + \cdots + \log_2 w_{\mathtt{len}-1} = 8n - z_b\).

An inhomogeneous `WOTS`<sup>`C`</sup> private key consists of `len` secret \(n\)-byte values. In `CEDRUS`<sup>+</sup>`C`, these are all generated from an \(n\)-byte secret seed \(\mathbf{SK}\).`seed` using \(\mathbf{PRF}\). Hash chains of different lengths are then created from the secret values using a chaining function, and the end nodes from each of the chains are hashed to derive the inhomogeneous `WOTS`<sup>`C`</sup> public key. The hash chains are computed by the `chain` function given by Algorithm 3. The `chain` function takes an \(n\)-byte string \(\mathfrak{n}\) and integers \(s\) and \(i\) (where \(i + s < w\)) as input and returns the result of iterating a hash function \(\mathbf{F}\) on the input \(s\) times, starting from an index of \(i\). The `chain` function also requires as input \(\mathbf{PK}\).`seed`, which is part of the `CEDRUS`<sup>+</sup>`C` public key, and an address ADRS. The type in ADRS must be set to `OTS_HASH`, and the layer address, tree address, key pair address, and chain address must be set to the address of the chain being computed. The `chain` function updates the hash address in ADRS with each iteration to specify the current position in the chain prior to ADRS's use in \(\mathbf{F}\).

**Algorithm 3:** `chain`\((\mathfrak{n}, i, s, \mathbf{PK}.\mathtt{seed}, \text{ADRS})\)

**Input:** An \(n\)-byte element \(\mathfrak{n}\), starting index \(i\), number of steps \(s\), the public seed \(\mathbf{PK}.\mathtt{seed}\), and the address ADRS \
**Output:** An \(n\)-byte element (a node of the hash chain) \
1: **ASSERT** \(\text{ADRS}.\mathtt{addrType} = \mathtt{OTS\_Hash}\) \
2: \(tmp \leftarrow \mathfrak{n}\) \
3: **for** \(j\) from \(i\) to \(i + s - 1\) **do** \
4: &emsp;\(\text{ADRS}.\mathtt{setHashAddress}(j)\) \
5: &emsp;\(tmp \leftarrow \mathbf{F}(\mathbf{PK}.\mathtt{seed}, \text{ADRS}, tmp)\) \
6: **return** \(tmp\)

### 1.6.1 OTS Public Key Generation

The \(\mathtt{pkGen}_{\mathtt{OTS}}\) function given by Algorithm 4 generates the `WOTS`<sup>`C`</sup> public keys. It takes \(\mathbf{SK}\).`seed` and \(\mathbf{PK}\).`seed` from the `WOTS`<sup>`C`</sup> private key and an address as input. The type in the address ADRS must be set to `OTS_HASH`, and the layer address, tree address, and key pair address must encode the address of the `WOTS`<sup>`C`</sup> public key to be generated. Lines 5 through 9 in Algorithm 4 generate the end nodes of the hash chains. For each of the `len` end nodes,

<!-- PDF page 22 -->

the corresponding secret value is generated in line 7, and the `chain` function is called to compute the end node of the hash chain. Once the `len` end nodes are computed, they are compressed into a single \(n\)-byte value in lines 10 through 13.

**Algorithm 4:** \(\mathtt{pkGen}_{\mathtt{OTS}}(\mathbf{SK}.\mathtt{seed}, \mathbf{PK}.\mathtt{seed}, \text{ADRS})\)

**Input:** Secret seed \(\mathbf{SK}.\mathtt{seed}\), public seed \(\mathbf{PK}.\mathtt{seed}\), the address ADRS \
**Output:** The \(n\)-byte public key of the OTS (a leaf node of an `XMSS` tree) \
1: **ASSERT** \(\text{ADRS}.\mathtt{addrType} = \mathtt{OTS\_Hash}\) \
2: \(\mathsf{skADRS} \leftarrow \text{ADRS}\) \
3: \(\mathsf{skADRS}.\mathtt{setTypeAndClear}(\mathtt{OTS\_PRF})\) \
4: \(\mathsf{skADRS}.\mathtt{setKeyPairAddress}(\text{ADRS}.\mathtt{getKeyPairAddress}())\) \
5: **for** \(i\) from 0 to \(\mathtt{len} - 1\) **do** \
6: &emsp;\(\mathsf{skADRS}.\mathtt{setChainAddress}(i)\) \
7: &emsp;\(sk \leftarrow \mathbf{PRF}(\mathbf{PK}.\mathtt{seed}, \mathbf{SK}.\mathtt{seed}, \mathsf{skADRS})\) \
8: &emsp;\(\text{ADRS}.\mathtt{setChainAddress}(i)\) \
9: &emsp;\(tmp[i] \leftarrow \mathtt{chain}(sk, 0, w_i - 1, \mathbf{PK}.\mathtt{seed}, \text{ADRS})\) \
10: \(\mathsf{otspkADRS} \leftarrow \text{ADRS}\) \
11: \(\mathsf{otspkADRS}.\mathtt{setTypeAndClear}(\mathtt{OTS\_PK})\) \
12: \(\mathsf{otspkADRS}.\mathtt{setKeyPairAddress}(\text{ADRS}.\mathtt{getKeyPairAddress}())\) \
13: \(pk \leftarrow \mathbf{T}_{\mathtt{len}}(\mathbf{PK}.\mathtt{seed}, \mathsf{otspkADRS}, tmp)\) \
14: **return** \(pk\)

**Figure 1.10:** Inhomogeneous `WOTS`<sup>`C`</sup> signature data format

> **[Figure description]** A single bordered column of four stacked boxes (signature layout), top to bottom, separated by horizontal rules:
>
> | Order | Box label | Size |
> |---|---|---|
> | 1 (first) | \(\mathtt{ctr}_{\mathtt{OTS}}\) | 4 bytes |
> | 2 | One node in chain 0 | \(n\) bytes |
> | 3 | \(\cdots\ \cdots\) | not labelled |
> | 4 (last) | One node in chain \(\mathtt{len} - 1\) | \(n\) bytes |

### 1.6.2 OTS Signature Generation

An inhomogeneous `WOTS`<sup>`C`</sup> signature is a \((n_{\mathtt{ctr}}^{\mathtt{OTS}} + \mathtt{len} \cdot n)\)-byte string, containing an \(n_{\mathtt{ctr}}^{\mathtt{OTS}}\)-byte counter and an array of `len` \(n\)-byte strings as shown in Figure 1.10. The \(\mathtt{Sign}_{\mathtt{OTS}}\) function given by Algorithm 5 generates the inhomogeneous `WOTS`<sup>`C`</sup> signature. In addition to the \(n\)-byte message to be signed, \(\mathtt{Sign}_{\mathtt{OTS}}\) takes \(\mathbf{SK}\).`seed` and \(\mathbf{PK}\).`seed` from the `CEDRUS`<sup>+</sup>`C` private key and an address as input. The type in the address ADRS must be set to `OTS_HASH`, and the layer address, tree address, and key pair address must encode the address of the `WOTS`<sup>`C`</sup> key that is used to sign the message. Firstly, \(\mathtt{Sign}_{\mathtt{OTS}}\) repeatedly hash the \(n\)-byte message \(\mathfrak{n}\) with a counter encoded in an address to obtain the output `digest` until the conditions

\[
\begin{cases}
\mathtt{leadingBits}(\mathtt{digest}, z_b) = 0^{z_b} \\
\mathtt{IntSeq}_{\mathbf{w}}(\mathtt{trailingBits}(\mathtt{digest}, 8n - z_b)) \in \mathcal{C}_{\mathsf{s}}(\prod_{j=0}^{l-1} [w_j])
\end{cases}
\tag{1.5}
\]

<!-- PDF page 23 -->

are fulfilled (Lines 4 through 8). Then, the least significant \((8n - z_b)\)-bit segment of `digest` is encoded into a vector \((s_0, \cdots, s_{\mathtt{len}-1})\) of `len` integers in \([w_0] \times \cdots [w_{\mathtt{len}-1}]\) (Line 10). For each of the `len` integers, Lines 15 through 18 compute the node in the hash chain that corresponds to the integer. The inhomogeneous `WOTS`<sup>`C`</sup> signature contains the \(n_{\mathtt{ctr}}^{\mathtt{OTS}}\)-byte counter and the `len` computed \(n\)-byte nodes.

**Algorithm 5:** \(\mathtt{Sign}_{\mathtt{OTS}}(\mathfrak{n}, \mathbf{SK}.\mathtt{seed}, \mathbf{PK}.\mathtt{seed}, \text{ADRS})\)

**Input:** An \(n\)-byte element \(\mathfrak{n}\) (typically the root of an `XMSS` tree or `PORS` tree), Secret seed \(\mathbf{SK}.\mathtt{seed}\), public seed \(\mathbf{PK}.\mathtt{seed}\), and the address ADRS \
**Output:** OTS signature \
1: \(\mathsf{rootHashAddr} \leftarrow \text{ADRS}\) \
2: \(\mathsf{rootHashAddr}.\mathtt{setTypeAndClear}(\mathtt{ROOT\_HASH})\) \
3: \(\mathsf{rootHashAddr}.\mathtt{setKeyPairAddress}(\text{ADRS}.\mathtt{getKeyPairAddress}())\) \
4: \(\mathtt{digest} \leftarrow \mathbf{H}_{\mathtt{Root}}(\mathbf{PK}.\mathtt{seed}, \mathsf{rootHashAddr}, \mathfrak{n})\) \
5: \(\mathsf{cs} \leftarrow \left\lfloor \frac{(w_0 - 1) + \cdots + (w_{\mathtt{len}-1} - 1)}{2} \right\rfloor\) \
6: **while** \(\mathtt{leadingBits}(\mathtt{digest}, z_b) \neq 0^{z_b}\) or \(\mathtt{IntSeq}_{\mathbf{w}}(\mathtt{trailingBits}(\mathtt{digest}, 8n - z_b)) \notin \mathcal{C}_{\mathsf{s}}(\prod_{j=0}^{l-1} [w_j])\) **do** \
7: &emsp;\(\mathsf{rootHashAddr}.\mathtt{counterIncrement}()\) \
8: &emsp;\(\mathtt{digest} \leftarrow \mathbf{H}_{\mathtt{Root}}(\mathbf{PK}.\mathtt{seed}, \mathsf{rootHashAddr}, \mathfrak{n})\) \
9: \(ctr \leftarrow \mathsf{rootHashAddr}.\mathtt{getCounter}()\) \
10: \((s_0, \cdots, s_{\mathtt{len}-1}) \leftarrow \mathtt{IntSeq}_{\mathbf{w}}(\mathtt{trailingBits}(\mathtt{digest}, 8n - z_b))\) \
11: \(\mathsf{skADRS} \leftarrow \text{ADRS}\) \
12: \(\mathsf{skADRS}.\mathtt{setTypeAndClear}(\mathtt{OTS\_PRF})\) \
13: \(\mathsf{skADRS}.\mathtt{setKeyPairAddress}(\text{ADRS}.\mathtt{getKeyPairAddress}())\) \
14: **for** for \(i\) from 0 to \(\mathtt{len} - 1\) **do** \
15: &emsp;\(\mathsf{skADRS}.\mathtt{setChainAddress}(i)\) \
16: &emsp;\(sk \leftarrow \mathbf{PRF}(\mathbf{PK}.\mathtt{seed}, \mathbf{SK}.\mathtt{seed}, \mathsf{skADRS})\) \
17: &emsp;\(\text{ADRS}.\mathtt{setChainAddress}(i)\) \
18: &emsp;\(sig[i] \leftarrow \mathtt{chain}(sk, 0, s_i, \mathbf{PK}.\mathtt{seed}, \text{ADRS})\) \
19: **return** \(ctr \parallel sig\)

### 1.6.3 Computing an OTS Public Key From a Signature

Verifying a `WOTS`<sup>`C`</sup> signature involves computing a public-key value from a message and signature value. Verification succeeds if the correct public-key value is computed, which is determined by using the computed public-key value along with other information to compute a candidate \(\mathbf{PK}\).`root` value and then comparing that value to the known value of \(\mathbf{PK}\).`root` from the `CEDRUS`<sup>+</sup>`C` public key. This section describes \(\mathtt{pkFromSig}_{\mathtt{OTS}}\) (Algorithm 6), a function that computes a candidate `WOTS`<sup>`C`</sup> public key from a `WOTS`<sup>`C`</sup> signature and corresponding message.

In addition to an \(n\)-byte message \(M\) and a \((n_{\mathtt{ctr}}^{\mathtt{OTS}} + \mathtt{len} \cdot n)\)-byte signature \(\mathbf{SIG}_{\mathtt{OTS}}\), which is interpreted as a \(n_{\mathtt{ctr}}^{\mathtt{OTS}}\)-byte counter concatenated with an array of `len` \(n\)-byte strings, the \(\mathtt{pkFromSig}_{\mathtt{OTS}}\) function takes \(\mathbf{PK}\).`seed` from the `CEDRUS`<sup>+</sup>`C` public key and an address as

<!-- PDF page 24 -->

input. The type of the address ADRS must be set to `OTS_HASH`, and the layer address, tree address, and key pair address must encode the address of the `WOTS`<sup>`C`</sup> key that was used to sign the message.

Lines 1 and 2 of Algorithm 6 extract the counter and array of `len` \(n\)-byte hash chain nodes. Lines 8 through 10 compute the end nodes for each of the chains using the signature value as the starting point and the message value to determine the number of iterations that need to be performed to get to the end node. Finally, the computed end nodes are compressed by Line 14.

**Algorithm 6:** \(\mathtt{pkFromSig}_{\mathtt{OTS}}(\mathbf{SIG}_{\mathtt{OTS}}, M, \mathbf{PK}.\mathtt{seed}, \text{ADRS})\)

**Input:** OTS signature \(\mathbf{SIG}_{\mathtt{OTS}}\), message \(M\), public seed \(\mathbf{PK}.\mathtt{seed}\), and the address ADRS \
**Output:** The OTS public key derived from \(\mathbf{SIG}_{\mathtt{OTS}}\) \
1: \(\mathtt{ctr} \leftarrow \mathbf{SIG}_{\mathtt{OTS}}.\mathtt{getCounter}()\) \
2: \(sig \leftarrow \mathbf{SIG}_{\mathtt{OTS}}.\mathtt{getNodeArray}()\) \
3: \(\mathsf{rootHashAddr} \leftarrow \text{ADRS}\) \
4: \(\mathsf{rootHashAddr}.\mathtt{setTypeAndClear}(\mathtt{ROOT\_HASH})\) \
5: \(\mathsf{rootHashAddr}.\mathtt{setKeyPairAddress}(\text{ADRS}.\mathtt{getKeyPairAddress}())\) \
6: \(\mathtt{digest} \leftarrow \mathbf{H}_{\mathtt{Root}}(\mathbf{PK}.\mathtt{seed}, \mathsf{rootHashAddr}, M)\) \
7: \((s_0, \cdots, s_{\mathtt{len}-1}) \leftarrow \mathtt{IntSeq}_{\mathbf{w}}(\mathtt{trailingBits}(\mathtt{digest}, 8n - z_b))\) \
8: **for** for \(i\) from 0 to \(\mathtt{len} - 1\) **do** \
9: &emsp;\(\text{ADRS}.\mathtt{setChainAddress}(i)\) \
10: &emsp;\(tmp[i] \leftarrow \mathtt{chain}(sig[i], s_i, w - 1 - s_i, \mathbf{PK}.\mathtt{seed}, \text{ADRS})\) \
11: \(\mathsf{otspkADRS} \leftarrow \text{ADRS}\) \
12: \(\mathsf{otspkADRS}.\mathtt{setTypeAndClear}(\mathtt{OTS\_PK})\) \
13: \(\mathsf{otspkADRS}.\mathtt{setKeyPairAddress}(\text{ADRS}.\mathtt{getKeyPairAddress}())\) \
14: \(pk_{\mathtt{OTS}} \leftarrow \mathbf{T}_{\mathtt{len}}(\mathbf{PK}.\mathtt{seed}, \mathsf{otspkADRS}, tmp)\) \
15: **return** \(pk_{\mathtt{OTS}}\)

## 1.7 eXtended Merkle Signature Scheme (`XMSS`)

An `XMSS` tree in layer \(i\) has \(2^{h_i}\) leaves with each one being the public key of an inhomogeneous `WOTS`<sup>`C`</sup> one-time signature. It allows the leaf nodes to be authenticated using a single \(n\)-byte `XMSS` public key (i.e., the root of the `XMSS` tree). An `XMSS` signature is \(n_{\mathtt{ctr}}^{\mathtt{OTS}} + \mathtt{len} \cdot n + h_i \cdot n\) bytes in length and consists of an inhomogeneous `WOTS`<sup>`C`</sup> signature and an authentication path as illustrated in Figure 1.11. The authentication path is an array of nodes from the Merkle tree – one from each level of the tree, except for the root – that allows the verifier to compute the root of the `XMSS` tree when used in conjunction with the public key of the one-time signature.

### 1.7.1 Generating a Merkle Hash Tree

The `xmssNode` function (Algorithm 7) computes the nodes of an `XMSS` tree. The `xmssNode` function takes as input \(\mathbf{SK}\).`seed` and \(\mathbf{PK}\).`seed` from the private key, a target node index \(i\) (the index of the node being computed), a target node height \(z\) (the height within the

<!-- PDF page 25 -->

**Figure 1.11:** `XMSS` signature data format for the \(i\)-th layer

> **[Figure description]** A single bordered column of four stacked boxes (signature layout), top to bottom, separated by horizontal rules:
>
> | Order | Box label | Size |
> |---|---|---|
> | 1 (first) | \(\mathbf{SIG}_{\mathtt{OTS}}\) | \(4 + \mathtt{len} \cdot n\) bytes |
> | 2 | The 0-th element of \(\mathbf{AUTH}\) | \(n\) bytes |
> | 3 | \(\cdots\ \cdots\) (elided elements of \(\mathbf{AUTH}\)) | not labelled |
> | 4 (last) | The \((h_i - 1)\)-th element of \(\mathbf{AUTH}\) | \(n\) bytes |

Merkle tree of the node being computed) and an address. The address ADRS must have the layer address and tree address set to the `XMSS` tree within which the node is being computed.

Each node in an `XMSS` tree is the root of a subtree, and Algorithm 7 computes the root of the subtree recursively. If the subtree consists of a single leaf node, then the function simply returns the value of the corresponding `WOTS`<sup>`C`</sup> public key (Lines 2 through 4). Otherwise, the function computes the roots of the left subtree (Line 6) and right subtree (Line 7) and hashes them together (Line 11).

**Algorithm 7:** \(\mathtt{xmssNode}(\mathbf{SK}.\mathtt{seed}, i, z, \mathbf{PK}.\mathtt{seed}, \text{ADRS})\)

**Input:** Secret \(\mathbf{SK}.\mathtt{seed}\), target node index \(i\), target node height \(z\), public seed \(\mathbf{PK}.\mathtt{seed}\), address ADRS \
**Output:** \(n\)-byte `XMSS` tree node \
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

### 1.7.2 Generating an `XMSS` Signature

The \(\mathtt{Sign}_{\mathtt{XMSS}}\) function (Algorithm 8) creates an `XMSS` signature on an \(n\)-byte message \(M\) by creating an authentication path (Lines 3 through 4) and signing \(M\) with the appropriate `WOTS`<sup>`C`</sup> key (Lines 5 through 7). In addition to \(M\), \(\mathtt{Sign}_{\mathtt{XMSS}}\) takes \(\mathbf{SK}\).`seed` and \(\mathbf{PK}\).`seed` from the `CEDRUS`<sup>+</sup>`C` private key, an address, and an index as input. The address ADRS must have the layer address and tree address set to the `XMSS` key that is being used to sign the message, and the index `idx` must be the index of the `WOTS`<sup>`C`</sup> key within the `XMSS` tree that will be used to sign the message. The authentication path consists of the sibling nodes of each node that is on the path from the `WOTS`<sup>`C`</sup> key used to the root. In Line 3 of Algorithm

<!-- PDF page 26 -->

8, \(\lfloor \mathtt{idx}/2^j \rfloor\) is the on path node, and \(\lfloor \mathtt{idx}/2^j \rfloor \oplus 1\) is the authentication path node. Line 4 computes the value of the authentication path node.

**Algorithm 8:** \(\mathtt{Sign}_{\mathtt{XMSS}}(M, \mathbf{SK}.\mathtt{seed}, \mathtt{idx}, \mathbf{PK}.\mathtt{seed}, \text{ADRS})\)

**Input:** \(n\)-byte message \(M\), secret seed \(\mathbf{SK}.\mathtt{seed}\), index \(\mathtt{idx}\), public seed \(\mathbf{PK}.\mathtt{seed}\), address ADRS \
**Output:** `XMSS` signature \(\sigma_{\mathtt{XMSS}}\) \
1: \(i \leftarrow \text{ADRS}.\mathtt{getLayerAddress}()\) \
2: **for** \(j\) from 0 to \(h_i - 1\) **do** \
3: &emsp;\(k \leftarrow \lfloor \mathtt{idx}/2^j \rfloor \oplus 1\) \
4: &emsp;\(\mathtt{Auth}[j] \leftarrow \mathtt{xmssNode}(\mathbf{SK}.\mathtt{seed}, k, j, \mathbf{PK}.\mathtt{seed}, \text{ADRS})\) \
5: \(\text{ADRS}.\mathtt{setTypeAndClear}(\mathtt{OTS\_HASH})\) \
6: \(\text{ADRS}.\mathtt{setKeyPairAddress}(\mathtt{idx})\) \
7: \(\sigma_{\mathtt{OTS}} \leftarrow \mathtt{Sign}_{\mathtt{OTS}}(M, \mathbf{SK}.\mathtt{seed}, \mathbf{PK}.\mathtt{seed}, \text{ADRS})\) \
8: \(\sigma_{\mathtt{XMSS}} \leftarrow \sigma_{\mathtt{OTS}} \parallel \mathtt{Auth}\) \
9: **return** \(\sigma_{\mathtt{XMSS}}\)

### 1.7.3 Computing an `XMSS` Public Key from a `XMSS` Signature

Verifying an `XMSS` signature from the \(i\)-th layer involves computing a public-key value from a message and an `XMSS` signature value. Verification succeeds if the correct public-key value is computed, which is determined by using the computed public-key value along with other information to compute a candidate \(\mathbf{PK}\).`root` value and then comparing that value to the known value of \(\mathbf{PK}\).`root` from the `CEDRUS`<sup>+</sup>`C` public key. This section describes \(\mathtt{pkFromSig}_{\mathtt{XMSS}}\) (Algorithm 9), a function that computes a candidate `XMSS` public key from an `XMSS` signature and corresponding message.

In addition to an \(n\)-bytemessage \(M\) and an \((n_{\mathtt{ctr}}^{\mathtt{OTS}} + (\mathtt{len} + h_i) \cdot n)\)-byte signature \(\mathbf{SIG}_{\mathtt{XMSS}}\), \(\mathtt{pkFromSig}_{\mathtt{XMSS}}\) takes \(\mathbf{PK}\).`seed` from the `CEDRUS`<sup>+</sup>`C` public key, an address, and an index as input. The address ADRS must be set to the layer address and tree address of the `XMSS` key that was used to sign the message, and the index `idx` must be the index of the `WOTS`<sup>`C`</sup> key within the `XMSS` tree that was used to sign the message. Algorithm 9 begins by computing the `WOTS`<sup>`C`</sup> public key in Lines 1 through 5. The root is then computed in Lines 6 through 17. Starting with the leaf node (i.e., the `WOTS`<sup>`C`</sup> public key), a node at each level of the tree is computed by hashing together the node computed in the previous iteration with the corresponding authentication path node. In Lines 13 and 16, \(\mathbf{AUTH}\) is interpreted as an array of \(h_i\) \(n\)-byte strings.

<!-- PDF page 27 -->

**Algorithm 9:** \(\mathtt{pkFromSig}_{\mathtt{XMSS}}(\mathtt{idx}, \mathbf{SIG}_{\mathtt{XMSS}}, M, \mathbf{PK}.\mathtt{seed}, \text{ADRS})\)

**Input:** Index `idxLeaf`, `XMSS` signature \(\mathbf{SIG}_{\mathtt{XMSS}}\), \(n\)-byte message \(M\), public seed \(\mathbf{PK}.\mathtt{seed}\), and address ADRS \
**Output:** \(n\)-byte root value of an `XMSS` tree \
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

<!-- PDF page 28 -->

## 1.8 The `CEDRUS`<sup>+</sup>`C` Hypertree Signature

As described in Section 1.4, a `CEDRUS`<sup>+</sup>`C` hypertree is a tree of `XMSS` trees. The `XMSS` keys at the lowest layer are used to sign `PORS` public keys, and the `XMSS` keys at every other layer are used to sign the `XMSS` public keys at the layer below. The top layer (layer \(d - 1\)) is a single `XMSS` tree, and the public key of this `XMSS` key pair (i.e., the root of the Merkle tree) is the public key of the hypertree (\(\mathbf{PK}\).`root`). The lowest layer has \(2^{h-h_0}\) `XMSS` trees, providing \(2^h\) `WOTS`<sup>`C`</sup> keys to sign `PORS` keys.

### 1.8.1 Hypertree Signature Generation

A `CEDRUS`<sup>+</sup>`C` hypertree signature is \(d \cdot n^{\mathtt{OTS}}_{\mathtt{ctr}} + (d \cdot \mathtt{len} + h) \cdot n\) bytes in length and consists of a sequence of \(d\) `XMSS` signatures, starting with a signature generated using an `XMSS` key at the lowest layer and ending with a signature generated using the `XMSS` key at the top layer (see Figure 1.12).

In addition to the \(n\)-byte message \(M\), the `sign`\(_{\texttt{HT}}\) function given by Algorithm 10 takes as input \(\mathbf{SK}\).`seed` and \(\mathbf{PK}\).`seed` from the `CEDRUS`<sup>+</sup>`C` private key, the index `idxTree` of the `XMSS` tree at the lowest layer that will sign the message, and the index `idxLeaf` of the `WOTS`<sup>`C`</sup> key within the `XMSS` tree that will sign the message .

**Figure 1.12:** Hypertree signature data format

> **[Figure description]** A single bordered column of four stacked boxes (hypertree signature layout), top to bottom, separated by horizontal rules:
>
> | Order | Box label | Size |
> |---|---|---|
> | 1 (first) | \(\mathbf{SIG}_{\mathtt{XMSS}}\) for layer 0 | \(4 + (h_0 + \mathtt{len}) \cdot n\) bytes |
> | 2 | \(\mathbf{SIG}_{\mathtt{XMSS}}\) for layer 1 | \(4 + (h_1 + \mathtt{len}) \cdot n\) bytes |
> | 3 | \(\cdots\ \cdots\) (elided layers) | not labelled |
> | 4 (last) | \(\mathbf{SIG}_{\mathtt{XMSS}}\) for layer \(d - 1\) | \(4 + (h_{d-1} + \mathtt{len}) \cdot n\) bytes |

Algorithm 10 begins in Lines 1 through 3 by signing \(M\) with the specified `XMSS` key using the `WOTS`<sup>`C`</sup> key within that `XMSS` key specified by `idxLeaf`. The `XMSS` public key is obtained (Line 5 or 14) for each successive layer and signed by the appropriate key at the next higher level (Lines 7 through 11).

### 1.8.2 Hypertree Signature Verification

Hypertree signature verification works by making \(d\) calls to `pkFromSig`\(_{\texttt{XMSS}}\) (Algorithm 9) and comparing the result to the public key of the hypertree.

In addition to the \(n\)-byte message \(M\) and the \((d \cdot n^{\mathtt{OTS}}_{\mathtt{ctr}} + (d \cdot \mathtt{len} + h) \cdot n)\)-byte signature \(\mathbf{SIG}_{\texttt{HT}}\), `verify`\(_{\texttt{HT}}\) (Algorithm 11) takes as input \(\mathbf{PK}\).`seed` and \(\mathbf{PK}\).`root` from the `CEDRUS`<sup>+</sup>`C` public key, the index `idxTree` of the `XMSS` tree at the lowest layer that signed the message, and the index `idxLeaf` of the `WOTS`<sup>`C`</sup> key within the `XMSS` tree that signed the message.

At each layer, either the message \(M\) or the computed public key of the `XMSS` key at the lower layer is provided along with the appropriate `XMSS` signature to `pkFromSig`\(_{\texttt{XMSS}}\) in order to obtain the layer's computed `XMSS` public key. If the computed `XMSS` public key of the top layer tree is the same as the known hypertree public key, \(\mathbf{PK}\).`root`, then verification succeeds.

<!-- PDF page 29 -->

**Algorithm 10** \(\mathtt{sign}_{\texttt{HT}}(M, \mathbf{SK}.\mathtt{seed}, \mathbf{PK}.\mathtt{seed}, \mathtt{idxTree}, \mathtt{idxLeaf})\)

**Input:** Message \(M \in \mathbb{F}_2^n\), private seed \(\mathbf{SK}.\mathtt{seed}\), public seed \(\mathbf{PK}.\mathtt{seed}\), `XMSS` tree index \(\mathtt{idxTree}\), leaf index \(\mathtt{idxLeaf}\) \
**Output:** Hypertree signature \(\sigma_{\texttt{HT}}\) \
1: \(\mathrm{ADRS} \leftarrow \mathtt{toByte}(0, 32)\) \
2: \(\mathrm{ADRS}.\mathtt{setTreeAddress}(\mathtt{idxTree})\) \
3: \(\sigma_{\texttt{XMSS}} \leftarrow \mathtt{sign}_{\texttt{XMSS}}(M, \mathbf{SK}.\mathtt{seed}, \mathtt{idxLeaf}, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS})\) \
4: \(\sigma_{\texttt{HT}} \leftarrow \sigma_{\texttt{XMSS}}\) \
5: \(root \leftarrow \mathtt{pkFromSig}_{\texttt{XMSS}}(\mathtt{idxLeaf}, \sigma_{\texttt{XMSS}}, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS})\) \
6: **for** \(j\) from 1 to \(d - 1\) **do** \
7: &emsp;\(\mathtt{idxLeaf} \leftarrow \mathtt{idxTree} \bmod 2^{h_j}\) \
8: &emsp;\(\mathtt{idxTree} \leftarrow \mathtt{idxTree} \gg h_j\) \
9: &emsp;\(\mathrm{ADRS}.\mathtt{setLayerAddress}(j)\) \
10: &emsp;\(\mathrm{ADRS}.\mathtt{setTreeAddress}(\mathtt{idxTree})\) \
11: &emsp;\(\sigma_{\texttt{XMSS}} \leftarrow \mathtt{Sign}_{\texttt{XMSS}}(root, \mathbf{SK}.\mathtt{seed}, \mathtt{idxLeaf}, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS})\) \
12: &emsp;\(\sigma_{\texttt{HT}} \leftarrow \sigma_{\texttt{HT}} \parallel \sigma_{\texttt{XMSS}}\) \
13: &emsp;**if** \(j < d - 1\) **then** \
14: &emsp;&emsp;\(root \leftarrow \mathtt{pkFromSig}_{\texttt{XMSS}}(\mathtt{idxLeaf}, \sigma_{\texttt{XMSS}}, root, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS})\) \
15: **return** \(\sigma_{\texttt{HT}}\)

## 1.9 The `FORS`<sup>+</sup>`C` Few-time Signature

`FORS`<sup>+</sup>`C` is a few-time signature scheme that is used to sign the digests of the actual messages. Unlike one-time signatures, for which forgeries become feasible if a key is used twice, the security of a `FORS`<sup>+</sup>`C` key degrades gradually as the number of signatures increases. `FORS`<sup>+</sup>`C` uses three parameters: \(k\), \(a\) and \(a'\). A `FORS`<sup>+</sup>`C` private key consists of \(k\) sets of \(t = 2^a\) \(n\)-byte strings, all of which are pseudorandomly generated from the seed \(\mathbf{SK}\).`seed`. Each of the \(k\) sets is formed into a Merkle tree, and the roots of the trees are hashed together to form the `FORS`<sup>+</sup>`C` public key. To sign a message, we first repeatedly hash the message with a counter \(\mathtt{ctr}_{\texttt{FTS}}\) until a specific \(a'\)-bit segment of the output is \(0^{a'}\). A signature on the message digest consists of the counter \(\mathtt{ctr}_{\texttt{FTS}}\), \(k\) elements from the private key, along with the authentication paths for each of these elements (see Figure 1.13).

**Figure 1.13:** `FORS`<sup>+</sup>`C` signature data format

> **[Figure description]** A boxed stack of six rows, top to bottom: "ctr_FTS (4 bytes)"; "Private key element for tree 0 (n bytes)"; "AUTH for tree 0 (a · n bytes)"; "··· ···"; "Private key element for tree k - 1 (n bytes)"; "AUTH for tree 0 (a · n bytes)".

<!-- PDF page 30 -->

**Algorithm 11** \(\mathtt{verify}_{\texttt{HT}}(M, \mathbf{SIG}_{\texttt{HT}}, \mathbf{PK}.\mathtt{seed}, \mathtt{idxTree}, \mathtt{idxLeaf}, \mathbf{PK}.\mathtt{root})\)

**Input:** Message \(M \in \mathbb{F}_2^n\), signature \(\mathbf{SIG}_{\texttt{HT}}\), public seed \(\mathbf{PK}.\mathtt{seed}\), `XMSS` tree index \(\mathtt{idxTree}\), leaf index \(\mathtt{idxLeaf}\), public key \(\mathbf{PK}.\mathtt{root}\) \
**Output:** Boolean \
1: \(\mathrm{ADRS} \leftarrow \mathtt{toByte}(0, 32)\) \
2: \(\mathrm{ADRS}.\mathtt{setTreeAddress}(\mathtt{idxTree})\) \
3: \(\mathbf{SIG}_{\texttt{tmp}} \leftarrow \mathbf{SIG}_{\texttt{HT}}.\mathtt{getXMSSSignature}(0)\) \
4: \(ctr_{\texttt{OTS}} \leftarrow \mathbf{SIG}.\mathtt{getCounter}_{\texttt{OTS}}()\) \
5: **if** \(ctr_{\texttt{OTS}}\) is valid **then** \
6: &emsp;\(node \leftarrow \mathtt{pkFromSig}_{\texttt{XMSS}}(\mathtt{idxLeaf}, \mathbf{SIG}_{\texttt{tmp}}, M, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS})\) \
7: &emsp;**for** \(j\) from 1 to \(d - 1\) **do** \
8: &emsp;&emsp;\(\mathtt{idxLeaf} \leftarrow \mathtt{idxTree} \bmod 2^{h_j}\) \
9: &emsp;&emsp;\(\mathtt{idxTree} \leftarrow \mathtt{idxTree} \gg h_j\) \
10: &emsp;&emsp;\(\mathrm{ADRS}.\mathtt{setLayerAddress}(j)\) \
11: &emsp;&emsp;\(\mathrm{ADRS}.\mathtt{setTreeAddress}(\mathtt{idxTree})\) \
12: &emsp;&emsp;\(ctr_{\texttt{OTS}} \leftarrow \mathbf{SIG}.\mathtt{getCounter}_{\texttt{OTS}}()\) \
13: &emsp;&emsp;**if** \(ctr_{\texttt{OTS}}\) is valid **then** \
14: &emsp;&emsp;&emsp;\(\mathbf{SIG}_{\texttt{tmp}} \leftarrow \mathbf{SIG}_{\texttt{HT}}.\mathtt{getXMSSSignature}(j)\) \
15: &emsp;&emsp;&emsp;\(node \leftarrow \mathtt{pkFromSig}_{\texttt{XMSS}}(\mathtt{idxLeaf}, \mathbf{SIG}_{\texttt{tmp}}, node, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS})\) \
16: &emsp;&emsp;**else** \
17: &emsp;&emsp;&emsp;**return** false \
18: &emsp;**if** \(node = \mathbf{PK}.\mathtt{root}\) **then** \
19: &emsp;&emsp;**return** true \
20: &emsp;**else** \
21: &emsp;&emsp;**return** false \
22: **else** \
23: &emsp;**return** false

### 1.9.1 Generating `FORS`<sup>+</sup>`C` Secret Values

The `skGen`\(_{\texttt{FORS}}\) function (Algorithm 12) generates the \(n\)-byte strings of the `FORS`<sup>+</sup>`C` private key. The function takes \(\mathbf{SK}\).`seed` and \(\mathbf{PK}\).`seed` from the `CEDRUS`<sup>+</sup>`C` private key, an address, and an index as input. The type in the address ADRS must be set to `FORS_TREE`, and the tree address and key pair address must be set to the index of the inhomogeneous `WOTS`<sup>`C`</sup> key within the `XMSS` tree that signs the `FORS` key. The layer address must be set to zero. The index `idx` is the index of the `FORS` secret value within the sets of `FORS` trees.

### 1.9.2 Computing the Nodes of a `FORS` Tree

The `node`\(_{\texttt{FORS}}\) function (Algorithm 13) computes the nodes of a `FORS` tree. It is the same as `xmssNode`, except that the leaf nodes are the hashes of the `FORS` secret values instead of inhomogeneous `WOTS`<sup>`C`</sup> public keys. The `node`\(_{\texttt{FORS}}\) function takes as input \(\mathbf{SK}\).`seed` and \(\mathbf{PK}\).`seed` from the `CEDRUS`<sup>+</sup>`C` private key, a target node index \(i\) (the index of the node being computed), a target node height \(z\) (the height within the `FORS` tree of the node being computed), and an address. The address ADRS must have the layer address set to zero

<!-- PDF page 31 -->

**Algorithm 12** \(\mathtt{skGen}_{\texttt{FTS}}(\mathbf{SK}.\mathtt{seed}, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS}, \mathtt{idx})\)

**Input:** Secret seed \(\mathbf{SK}.\mathtt{seed}\), public seed \(\mathbf{PK}.\mathtt{seed}\), address \(\mathrm{ADRS}\), secret key index \(\mathtt{idx}\) \
**Output:** \(n\)-byte `FORS` private key value \
1: \(\mathtt{skADRS} \leftarrow \mathrm{ADRS}\) \
2: \(\mathtt{skADRS}.\mathtt{setTypeAndClear}(\mathtt{FORS\_PRF})\) \
3: \(\mathtt{skADRS}.\mathtt{setKeyPairAddress}(\mathrm{ADRS}.\mathtt{getKeyPairAddress}())\) \
4: \(\mathtt{skADRS}.\mathtt{setTreeIndex}(\mathtt{idx})\) \
5: **return** \(\mathbf{PRF}(\mathbf{PK}.\mathtt{seed}, \mathbf{SK}.\mathtt{seed}, \mathtt{skADRS})\)

(since the `XMSS` tree that signs a `FORS` key is always at layer 0), the tree address set to the `XMSS` tree that signs the `FORS` key, the type set to `FORS_TREE`, and the key pair address set to the index of the inhomogeneous `WOTS`<sup>`C`</sup> key within the `XMSS` tree that signs the `FORS` key. The target node height and index must satisfy \(z \le a\) and \(i < k \cdot 2^{a-z}\).

Each node in the `FORS` tree is the root of a subtree, and Algorithm 13 computes the root of a subtree recursively. If the subtree consists of a single leaf node, then the function simply returns a hash of the node's private \(n\)-byte string (Lines 1 through 5). Otherwise, the function computes the roots of the left subtree (Line 7) and right subtree (Line 8) and hashes them together (Line 11).

**Algorithm 13** \(\mathtt{node}_{\texttt{FORS}}(\mathbf{SK}.\mathtt{seed}, i, z, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS})\)

**Input:** Secret \(\mathbf{SK}.\mathtt{seed}\)， targe node index \(i\), target node height \(z\), public seed \(\mathbf{PK}.\mathtt{seed}\), address \(\mathrm{ADRS}\) \
**Output:** An \(n\)-byte `FORS` tree node \
1: **if** \(z = 0\) **then** \
2: &emsp;\(sk \leftarrow \mathtt{skGen}_{\texttt{FORS}}(\mathbf{SK}.\mathtt{seed}, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS}, i)\) \
3: &emsp;\(\mathrm{ADRS}.\mathtt{setTreeHeight}(0)\) \
4: &emsp;\(\mathrm{ADRS}.\mathtt{setTreeIndex}(i)\) \
5: &emsp;\(node \leftarrow \mathbf{F}(\mathbf{PK}.\mathtt{seed}, \mathrm{ADRS}, sk)\) \
6: **else** \
7: &emsp;\(lnode \leftarrow \mathtt{node}_{\texttt{FORS}}(\mathbf{SK}.\mathtt{seed}, 2i, z - 1, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS})\) \
8: &emsp;\(rnode \leftarrow \mathtt{node}_{\texttt{FORS}}(\mathbf{SK}.\mathtt{seed}, 2i + 1, z - 1, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS})\) \
9: &emsp;\(\mathrm{ADRS}.\mathtt{setTreeHeight}(z)\) \
10: &emsp;\(\mathrm{ADRS}.\mathtt{setTreeIndex}(i)\) \
11: &emsp;\(node \leftarrow \mathbf{H}(\mathbf{PK}.\mathtt{seed}, \mathrm{ADRS}, lnode \parallel rnode)\) \
12: **return** \(node\)

### 1.9.3 Generating a `FORS`<sup>+</sup>`C` Signature

Assuming that a counter \(\mathtt{ctr}_{\texttt{FTS}}\) fulfilling the required condition has been identified, The `sign`\(_{\texttt{FORS}}\) function (Algorithm 14) signs a \((k \cdot a)\)-bit message digest \(\mathsf{md}\). In addition to the message digest, `sign`\(_{\texttt{FORS}}\) takes \(\mathbf{SK}\).`seed` and \(\mathbf{PK}\).`seed` from the `CEDRUS`<sup>+</sup>`C` private key and an address as input. The address ADRS must have the layer address set to zero (since the

<!-- PDF page 32 -->

`XMSS` tree that signs a `FORS` key is always at layer 0), the tree address set to the `XMSS` tree that signs the `FORS` key, the type set to `FORS_TREE`, and the key pair address set to the index of the inhomogeneous `WOTS`<sup>`C`</sup> key within the `XMSS` tree that signs the `FORS` key.

The `sign`\(_{\texttt{FORS}}\) function splits \(k \cdot a\) bits of \(\mathsf{md}\) into \(k\) \(a\)-bit strings (Line 2), each of which is interpreted as an integer between 0 and \(t - 1\). Each of these integers is used to select a secret value from one of the \(k\) sets (Line 4). For each secret value selected, an authentication path is computed and added to the signature (Lines 5 through 8).

**Algorithm 14** \(\mathtt{sign}_{\texttt{FORS}}(\mathtt{ctr}_{\texttt{FTS}}, \mathsf{md}, \mathbf{SK}.\mathtt{seed}, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS})\)

**Input:** Message digest \(\mathsf{md}\), secret seed \(\mathbf{SK}.\mathtt{seed}\)，public seed \(\mathbf{PK}.\mathtt{seed}\), address \(\mathrm{ADRS}\) \
**Output:** `FORS` signature \(\sigma_{\texttt{FORS}}\) \
1: \(\sigma_{\texttt{FORS}} \leftarrow \mathtt{ctr}_{\texttt{FTS}}\) \
2: \(indices \leftarrow \mathtt{base}_{2^b}(\mathsf{md}, a, k)\) \
3: **for** \(i\) from 0 to \(k - 1\) **do** \
4: &emsp;\(\sigma_{\texttt{FORS}} \leftarrow \sigma_{\texttt{FORS}} \parallel \mathtt{skGen}_{\texttt{FORS}}(\mathbf{SK}.\mathtt{seed}, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS}, i \cdot 2^a + indices[i])\) \
5: &emsp;**for** \(j\) from 0 to \(a - 1\) **do** \
6: &emsp;&emsp;\(s \leftarrow \lfloor indices[i]/2^j \rfloor \oplus 1\) \
7: &emsp;&emsp;\(\mathtt{Auth}[j] \leftarrow \mathtt{node}_{\texttt{FORS}}(\mathbf{SK}.\mathtt{seed}, i \cdot 2^{a-j} + s, j, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS})\) \
8: &emsp;\(\sigma_{\texttt{FORS}} \leftarrow \sigma_{\texttt{FORS}} \parallel \mathtt{Auth}\) \
9: **return** \(\sigma_{\texttt{FORS}}\)

### 1.9.4 Computing a `FORS`<sup>+</sup>`C` Public Key from a Signature

This section describes `pkFromSig`\(_{\texttt{FORS}}\) (Algorithm 15), a function that computes a candidate `FORS`<sup>+</sup>`C` public key from a `FORS`<sup>+</sup>`C` signature and corresponding message digest. In addition to a message digest \(\mathsf{md}\) and a \((4 + k \cdot (a + 1) \cdot n)\)-byte signature \(\mathbf{SIG}_{\texttt{FORS+C}}\), `pkFromSig`\(_{\texttt{FORS}}\) takes \(\mathbf{PK}\).`seed` from the `CEDRUS`<sup>+</sup>`C` public key and an address as input. The address ADRS must have the layer address set to zero (since the `XMSS` tree that signs a `FORS`<sup>+</sup>`C` key is always at layer 0), the tree address set to the `XMSS` tree that signs the `FORS`<sup>+</sup>`C` key, the type set to `FORS_TREE`, and the key pair address set to the index of the `WOTS`<sup>`C`</sup> key within the `XMSS` tree that signs the `FORS`<sup>+</sup>`C` key.

The `pkFromSig`\(_{\texttt{FORS}}\) function begins by computing the roots of each of the \(k\) Merkle trees (Lines 2 through 17). As in `sign`\(_{\texttt{FORS}}\), \(k \cdot a\) bits of the message digest are split into \(k\) \(a\)-bit strings (Line 1), each of which is interpreted as an integer between 0 and \(t - 1\). The integers are used to determine the locations in the Merkle trees of the secret values from the signature (Lines 3 through 5). The hashes of the secret values are computed (Line 6), and the hash values are used along with the corresponding authentication paths from the signature to compute the Merkle tree roots (Lines 7 through 17). Once all of the Merkle tree roots have been computed, they are hashed together to compute the `FORS`<sup>+</sup>`C` public key (Lines 18 through 21).

<!-- PDF page 33 -->

**Algorithm 15** \(\mathtt{pkFromSig}_{\texttt{FORS}}(\sigma_{\texttt{FORS}}, \mathsf{md}, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS})\)

**Input:** `FORS` signature \(\sigma_{\texttt{FORS}}\), message digest \(\mathsf{md}\), public seed \(\mathbf{PK}.\mathtt{seed}\), address \(\mathrm{ADRS}\) \
**Output:** `FORS` public key \(pk_{\texttt{FORS}}\) \
1: \(indicies \leftarrow \mathtt{base}_{2^b}(\mathsf{md}, a, k)\) \
2: **for** \(i\) from 0 to \(k - 1\) **do** \
3: &emsp;\(sk \leftarrow \sigma_{\texttt{FORS}}.\mathtt{getSK}(i)\) \
4: &emsp;\(\mathrm{ADRS}.\mathtt{setTreeHeight}(0)\) \
5: &emsp;\(\mathrm{ADRS}.\mathtt{setTreeIndex}(i \cdot 2^a + indices[i])\) \
6: &emsp;\(node[0] \leftarrow \mathbf{F}(\mathbf{PK}.\mathtt{seed}, \mathrm{ADRS}, sk)\) \
7: &emsp;\(\mathtt{Auth} \leftarrow \sigma_{\texttt{FORS}}.\mathtt{getAuth}(i)\) \
8: &emsp;**for** \(j\) from 0 to \(a - 1\) **do** \
9: &emsp;&emsp;\(\mathrm{ADRS}.\mathtt{setTreeHeight}(j + 1)\) \
10: &emsp;&emsp;**if** \(\lfloor indicies[i]/2^j \rfloor \bmod 2 = 0\) **then** \
11: &emsp;&emsp;&emsp;\(\mathrm{ADRS}.\mathtt{setTreeIndex}(\mathrm{ADRS}.\mathtt{getTreeIndex}()/2)\) \
12: &emsp;&emsp;&emsp;\(node[1] \leftarrow \mathbf{H}(\mathbf{PK}.\mathtt{seed}, \mathrm{ADRS}, node[0] \parallel \mathtt{Auth}[j])\) \
13: &emsp;&emsp;**else** \
14: &emsp;&emsp;&emsp;\(\mathrm{ADRS}.\mathtt{setTreeIndex}((\mathrm{ADRS}.\mathtt{getTreeIndex}() - 1)/2)\) \
15: &emsp;&emsp;&emsp;\(node[1] \leftarrow \mathbf{H}(\mathbf{PK}.\mathtt{seed}, \mathrm{ADRS}, \mathtt{Auth}[j] \parallel node[0])\) \
16: &emsp;&emsp;\(node[0] \leftarrow node[1]\) \
17: &emsp;\(root[i] \leftarrow node[0]\) \
18: \(\mathsf{forspkADRS} \leftarrow \mathrm{ADRS}\) \
19: \(\mathsf{forspkADRS}.\mathtt{setTypeAndClear}(\mathtt{FORS\_ROOTS})\) \
20: \(\mathsf{forspkADRS}.\mathtt{setKeyPairAddress}(\mathrm{ADRS}.\mathtt{getKeyPairAddress}())\) \
21: \(pk_{\texttt{FORS}} \leftarrow \mathbf{T}_k(\mathbf{PK}.\mathtt{seed}, \mathsf{forspkADRS}, root)\) \
22: **return** \(pk_{\texttt{FORS}}\)

## 1.10 The `CEDRUS`<sup>+</sup>`C` Signature Scheme

The `CEDRUS`<sup>+</sup>`C` private key contains a secret seed value and a secret PRF key. The public key consists of a key identifier \(\mathbf{PK}\).`seed` and the root of the hypertree. The parameters for `CEDRUS`<sup>+</sup>`C` are those specified previously for `WOTS`<sup>`C`</sup>, `XMSS`, the `CEDRUS`<sup>+</sup>`C` hypertree, and `FORS`<sup>+</sup>`C`. `CEDRUS`<sup>+</sup>`C` uses one additional parameter \(m\), which is the length in bytes of the message digest. It is computed as

\[
m = \left\lceil \frac{a'}{8} \right\rceil + \left\lceil \frac{k \cdot a}{8} \right\rceil + \left\lceil \frac{h - h_0}{8} \right\rceil + \left\lceil \frac{h_0}{8} \right\rceil .
\]

### 1.10.1 `CEDRUS`<sup>+</sup>`C` Key Generation

`CEDRUS`<sup>+</sup>`C` public keys contain two elements. The first is an \(n\)-byte public seed \(\mathbf{PK}\).`seed`, which is used in many hash function calls to provide domain separation between different `CEDRUS`<sup>+</sup>`C` key pairs. The second value is the hypertree public key \(\mathbf{PK}\).`root` (i.e., the root of the top layer `XMSS` tree). \(\mathbf{PK}\).`seed` shall be generated by a random bit generator supporting at least \(8n\) bits of security strength. The `CEDRUS`<sup>+</sup>`C` private key contains two random, secret

<!-- PDF page 34 -->

**Figure 1.14:** `CEDRUS`<sup>+</sup>`C` signature data format

> **[Figure description]** A boxed stack of three rows, top to bottom: "R (n bytes)"; "SIG_FORS+C (4 + k · (a + 1) · n bytes)"; "SIG_HT (4 · d + (h + d · len) · n bytes)".

\(n\)-byte values, including \(\mathbf{SK}\).`seed` and \(\mathbf{SK}\).`prf`. \(\mathbf{SK}\).`seed` is used to generate all of the OTS and FTS key elements. \(\mathbf{SK}\).`prf` is used to generate a randomization value for the randomized hashing of the message in `CEDRUS`<sup>+</sup>`C`. The private key also includes a copy of the public key. Both \(\mathbf{SK}\).`seed` and \(\mathbf{SK}\).`prf` shall be generated by a random bit generator supporting at least \(8n\) bits of security strength. Algorithm 16 generates a `CEDRUS`<sup>+</sup>`C` key pair. Lines 1 through 3 compute the root of the top layer `XMSS` tree. Line 4 bundles the three inputs and the computed \(\mathbf{PK}\).`root` into the private and public keys.

**Algorithm 16** \(\mathtt{keyGen}_{\texttt{SLH}}(\mathbf{SK}.\mathtt{seed}, \mathbf{SK}.\mathtt{prf}, \mathbf{PK}.\mathtt{seed})\)

**Input:** None \
**Input:** Secret seed \(\mathbf{SK}.\mathtt{seed}\), PRF key \(\mathbf{SK}.\mathtt{prf}\), public seed \(\mathbf{PK}.\mathtt{seed}\) \
**Output:** `CEDRUS`<sup>+</sup>`C` key pair \((\mathbf{SK}, \mathbf{PK})\) \
1: \(\mathrm{ADRS} \leftarrow \mathtt{toByte}(0, 32)\) \
2: \(\mathrm{ADRS}.\mathtt{setLayerAddress}(d - 1)\) \
3: \(\mathbf{PK}.\mathtt{root} \leftarrow \mathtt{xmssNode}(\mathbf{SK}.\mathtt{seed}, 0, h_{d-1}, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS})\) \
4: **return** \(((\mathbf{SK}.\mathtt{seed}, \mathbf{SK}.\mathtt{prf}, \mathbf{PK}.\mathtt{seed}, \mathbf{PK}.\mathtt{root}), (\mathbf{PK}.\mathtt{seed}, \mathbf{PK}.\mathtt{root}))\)

### 1.10.2 `CEDRUS`<sup>+</sup>`C` Signature Generation

A `CEDRUS`<sup>+</sup>`C` signature consists of an \(n\)-byte randomization string, a `FORS`<sup>+</sup>`C` signature, and a hypertree signature. Generating a `CEDRUS`<sup>+</sup>`C` signature (Algorithm 17) begins by creating an \(m\)-byte message digest (Lines 2 through 5). A PRF is used to create a message randomizer (Line 3), and it is hashed along with the message to create the digest (Line 5). Bits are then extracted from the message digest to be signed by the `FORS`<sup>+</sup>`C` key (Line 15), to select an `XMSS` tree (Lines 11 and 13), and to select a \(\mathtt{WOTS}^{\mathtt{C}}\) key and corresponding `FORS`<sup>+</sup>`C` key within that `XMSS` tree (Lines 12 and 14). Next, the `FORS`<sup>+</sup>`C` signature is computed (Lines 16 through 19), and the corresponding `FORS`<sup>+</sup>`C` public key is obtained (Line 20). Finally, the `FORS`<sup>+</sup>`C` public key is signed (Line 21).

\[
m = \left\lceil \frac{a'}{8} \right\rceil + \left\lceil \frac{k \cdot a}{8} \right\rceil + \left\lceil \frac{h - h_0}{8} \right\rceil + \left\lceil \frac{h_0}{8} \right\rceil .
\]

The message randomizer may be set in either a non-deterministic or deterministic way, depending on whether `addrnd` is provided as an input. For the “hedged” variant, `addrnd` is provided as an input, and `optRand` is set to `addrnd`. The hedged variant is the default and should be used on platforms where side-channel attacks are a concern. When using the hedged version, `addrnd` shall be an \(n\)-byte random value. While `addrnd` should ideally be generated by an random bit generator. For the deterministic variant, `addrnd` is not provided

<!-- PDF page 35 -->

**Algorithm 17** \(\mathtt{signInternal}_{\texttt{SLH}}(\mathsf{msg}, \mathbf{SK}, \mathtt{addrnd})\)

**Input:** Message \(\mathsf{msg}\), secret key \(\mathbf{SK} = (\mathbf{SK}.\mathtt{seed}, \mathbf{SK}.\mathtt{prf}, \mathbf{PK}.\mathtt{seed}, \mathbf{PK}.\mathtt{root})\), and an \(n\)-byte random number \(\mathtt{addrnd}\) (optional) \
**Output:** `SLH-DSA` signature \(\sigma\) \
1: \(\mathrm{ADRS} \leftarrow \mathtt{toByte}(0, 32)\) \
2: \(\mathtt{optRand} \leftarrow \mathtt{addrnd}\) \
3: \(\mathbf{R} \leftarrow \mathbf{PRF}_{\texttt{MSG}}(\mathbf{SK}.\mathtt{prf}, \mathtt{optRand}, \mathsf{msg})\) \
4: \(\mathtt{ctr}_{\texttt{FTS}} \leftarrow 0\) \
5: \(\mathtt{digest} \leftarrow \mathbf{H}_{\texttt{MSG}}(\mathbf{R}, \mathbf{PK}.\mathtt{seed}, \mathbf{PK}.\mathtt{root}, \mathsf{msg}, \mathtt{ctr}_{\texttt{FTS}})\) \
6: \(\mathtt{digest}' \leftarrow \mathtt{digest}[0 : \lceil \frac{a'}{8} \rceil]\) \
7: **while** \(\mathtt{trailingBits}(\mathtt{digest}', a') \ne 0^{a'}\) **do** \
8: &emsp;\(\mathtt{ctr}_{\texttt{FTS}} \leftarrow \mathtt{ctr}_{\texttt{FTS}} + 1\) \
9: &emsp;\(\mathtt{digest} \leftarrow \mathbf{H}_{\texttt{MSG}}(\mathbf{R}, \mathbf{PK}.\mathtt{seed}, \mathbf{PK}.\mathtt{root}, \mathsf{msg}, \mathtt{ctr}_{\texttt{FTS}})\) \
10: &emsp;\(\mathtt{digest}' \leftarrow \mathtt{digest}[0 : \lceil \frac{a'}{8} \rceil]\) \
11: \(\mathtt{idxTree} \leftarrow \mathtt{digest}[\lceil \frac{a'}{8} \rceil + \lceil \frac{k \cdot a}{8} \rceil : \lceil \frac{a'}{8} \rceil + \lceil \frac{k \cdot a}{8} \rceil + \lceil \frac{h - h_0}{8} \rceil]\) \
12: \(\mathtt{idxLeaf} \leftarrow \mathtt{digest}[\lceil \frac{a'}{8} \rceil + \lceil \frac{k \cdot a}{8} \rceil + \lceil \frac{h - h_0}{8} \rceil : \lceil \frac{a'}{8} \rceil + \lceil \frac{k \cdot a}{8} \rceil + \lceil \frac{h - h_0}{8} \rceil + \lceil \frac{h_0}{8} \rceil]\) \
13: \(\mathtt{idxTree} \leftarrow \mathtt{toInt}(\mathtt{idxTree}, \lceil \frac{h - h_0}{8} \rceil) \bmod 2^{h - h_0}\) \
14: \(\mathtt{idxLeaf} \leftarrow \mathtt{toInt}(\mathtt{idxLeaf}, \lceil \frac{h_0}{8} \rceil) \bmod 2^{h_0}\) \
15: \(\mathsf{md} \leftarrow \mathtt{digest}[\lceil \frac{a'}{8} \rceil : \lceil \frac{a'}{8} \rceil + \lceil \frac{k \cdot a}{8} \rceil]\) \
16: \(\mathrm{ADRS}.\mathtt{setTreeAddress}(\mathtt{idxTree})\) \
17: \(\mathrm{ADRS}.\mathtt{setTypeAndClear}(\mathtt{FORS\_TREE})\) \
18: \(\mathrm{ADRS}.\mathtt{setKeyPairAddress}(\mathtt{idxLeaf})\) \
19: \(\sigma_{\texttt{FORS+C}} \leftarrow \mathtt{sign}_{\texttt{FORS}}(\mathtt{ctr}_{\texttt{FTS}}, \mathsf{md}, \mathbf{SK}.\mathtt{seed}, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS})\) \
20: \(pk_{\texttt{FORS}} \leftarrow \mathtt{pkFromSig}_{\texttt{FORS}}(\sigma_{\texttt{FORS}}, \mathsf{md}, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS})\) \
21: \(\sigma_{\texttt{HT}} \leftarrow \mathtt{sign}_{\texttt{HT}}(pk_{\texttt{FORS}}, \mathbf{SK}.\mathtt{seed}, \mathbf{PK}.\mathtt{seed}, \mathtt{idxTree}, \mathtt{idxLeaf})\) \
22: \(\sigma \leftarrow \mathbf{R} \parallel \mathtt{ctr}_{\texttt{FTS}} \parallel \sigma_{\texttt{FORS}} \parallel \sigma_{\texttt{HT}}\) \
23: **return** \(\sigma\)

as an input, and `optRand` is set to \(\mathbf{PK}\).`seed`, which results in signing being deterministic (i.e., signing the same message twice will result in the same signature). The deterministic variant is available for platforms where a random bit generator is not available.

### 1.10.3 Signature Verification

As with signature generation, `CEDRUS`<sup>+</sup>`C` signature verification (Algorithm 18) begins by computing a message digest (Line 8) and then extracting \(\mathsf{md}\) (Line 17), `idxTree` (Lines 13 and 15), and `idxLeaf` (Lines 14 and 16) from the digest. A candidate `FORS`<sup>+</sup>`C` public key is then computed (Line 21), and the signature on the `FORS`<sup>+</sup>`C` key is verified (Line 22). If this signature verification succeeds, then the correct `FORS`<sup>+</sup>`C` public key was computed, and the signature \(\mathbf{SIG}\) on message \(\mathsf{msg}\) is valid.

<!-- PDF page 36 -->

**Algorithm 18** \(\mathtt{verifyInternal}_{\texttt{SLH}}(\mathsf{msg}, \mathbf{SIG}, \mathbf{PK})\)

**Input:** Message \(\mathsf{msg}\), signature \(\mathbf{SIG}\), public key \(\mathbf{PK} = (\mathbf{PK}.\mathtt{seed}, \mathbf{PK}.\mathtt{root})\) \
**Output:** Boolean \
1: **if** \(\lvert\mathbf{SIG}\rvert \ne n + n^{\texttt{FTS}}_{\texttt{ctr}} + k \cdot (a + 1) \cdot n + d \cdot (n^{\texttt{OTS}}_{\texttt{ctr}} + \mathtt{len} \cdot n) + h \cdot n\) **then** \
2: &emsp;**return** false \
3: \(\mathrm{ADRS} \leftarrow \mathtt{toByte}(0, 32)\) \
4: \(\mathbf{R} \leftarrow \mathbf{SIG}.\mathtt{getR}()\) \
5: \(\mathtt{ctr} \leftarrow \mathbf{SIG}.\mathtt{getCounter}_{\texttt{FTS}}()\) \
6: \(\mathbf{SIG}_{\texttt{FORS}} \leftarrow \mathbf{SIG}.\mathtt{getSIG}_{\texttt{FORS}}()\) \
7: \(\mathbf{SIG}_{\texttt{HT}} \leftarrow \mathbf{SIG}.\mathtt{getSIG}_{\texttt{HT}}()\) \
8: \(\mathtt{digest} \leftarrow \mathbf{H}_{\texttt{MSG}}(\mathbf{R}, \mathbf{PK}.\mathtt{seed}, \mathbf{PK}.\mathtt{root}, \mathsf{msg}, \mathtt{ctr})\) \
9: \(\mathtt{digest}' \leftarrow \mathtt{digest}[0 : \lceil \frac{a'}{8} \rceil]\) \
10: **if** \(\mathtt{trailingBits}(\mathtt{digest}', a') \ne 0^{a'}\) **then** \
11: &emsp;**return** False \
12: **else** \
13: &emsp;\(\mathtt{idxTree} \leftarrow \mathtt{digest}[\lceil \frac{a'}{8} \rceil + \lceil \frac{k \cdot a}{8} \rceil : \lceil \frac{a'}{8} \rceil + \lceil \frac{k \cdot a}{8} \rceil + \lceil \frac{h - h_0}{8} \rceil]\) \
14: &emsp;\(\mathtt{idxLeaf} \leftarrow \mathtt{digest}[\lceil \frac{a'}{8} \rceil + \lceil \frac{k \cdot a}{8} \rceil + \lceil \frac{h - h_0}{8} \rceil : \lceil \frac{a'}{8} \rceil + \lceil \frac{k \cdot a}{8} \rceil + \lceil \frac{h - h_0}{8} \rceil + \lceil \frac{h_0}{8} \rceil]\) \
15: &emsp;\(\mathtt{idxTree} \leftarrow \mathtt{toInt}(\mathtt{idxTree}, \lceil \frac{h - h_0}{8} \rceil) \bmod 2^{h - h_0}\) \
16: &emsp;\(\mathtt{idxLeaf} \leftarrow \mathtt{toInt}(\mathtt{idxLeaf}, \lceil \frac{h_0}{8} \rceil) \bmod 2^{h_0}\) \
17: &emsp;\(\mathsf{md} \leftarrow \mathtt{digest}[\lceil \frac{a'}{8} \rceil : \lceil \frac{a'}{8} \rceil + \lceil \frac{k \cdot a}{8} \rceil]\) \
18: &emsp;\(\mathrm{ADRS}.\mathtt{setTreeAddress}(\mathtt{idxTree})\) \
19: &emsp;\(\mathrm{ADRS}.\mathtt{setTypeAndClear}(\mathtt{PORS\_TREE})\) \
20: &emsp;\(\mathrm{ADRS}.\mathtt{setKeyPairAddress}(\mathtt{idxLeaf})\) \
21: &emsp;\(pk_{\texttt{PORS}} \leftarrow \mathtt{pkFromSig}_{\texttt{FORS}}(\mathbf{SIG}_{\texttt{FORS}}, \mathsf{md}, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS})\) \
22: &emsp;**return** \(\mathtt{verify}_{\texttt{HT}}(pk_{\texttt{FORS}}, \mathbf{SIG}_{\texttt{HT}}, \mathbf{PK}.\mathtt{seed}, \mathtt{idxTree}, \mathtt{idxLeaf}, \mathbf{PK}.\mathtt{root})\)

## 1.11 Parameter Sets and Instantiations

We provide 8 parameter sets as shown in Table 1.1. Each parameter set name indicates the bit security against generic classical attacks, and whether the parameter set was designed to create relatively small signatures (`s`) or to have relatively fast signature generation (`f`). A parameter set consists of parameters for the one-time signature (\(n\), \(\mathbf{w}\), \(z_b\) and \(\mathtt{len}\)), `XMSS` and the `CEDRUS`<sup>+</sup>`C` hypertree (\(h\), \(\mathbf{h}\) and \(d\)), the few-time signature (\(k\), \(a\) and \(a'\)) as well as instantiations for the cryptographic functions given in Table 1.2 and Table 1.3.

The functions described in Section 1.3 are instantiated differently in different algorithms as shown in Table 1.2 and Table 1.3. The functions \(\mathbf{PRF}\), \(\mathbf{F}\), \(\mathbf{H}\), \(\mathbf{H}_{\mathrm{Root}}\) and \(\mathbf{T}_l\) are heavily employed in key generation, signing and verification. To increase their efficiency, we pad the \(\mathbf{PK}\).`seed` input to one message block (i.e., 64 bytes) when the functions are instantiated with `SM3` (see Table 1.2). Since `SM3` is designed based on the Merkle-Damgård mode, this approach facilitates the reuse of intermediate state value after one-block computation. Finally, \(\mathrm{ADRS}^c\) in Table 1.2 represent the compression address of ADRS, where \(\mathrm{ADRS}^c\).`layerAddr` is the lowest byte of ADRS.`layerAddr` and \(\mathrm{ADRS}^c\).`addrType` is lowest byte of ADRS.`addrType`, \(\mathrm{ADRS}^c\).`treeAddr` is the lowest 8 bytes of ADRS.`treeAddr`. Therefore, the size of \(\mathrm{ADRS}^c\) is

<!-- PDF page 37 -->

22-byte, reducing the number of calls SM3.

<span style="color:red">**Warning:**</span> In this document, the cryptographic functions described in Section 1.3 are instantiated with hash functions or eXtended Output Functions (XOF) derived from SM3, which are provided in the `API_PKC.zip` file at https://niccs.org.cn/niccs/Download/API/API_PKC.zip. These functions are regarded as *ideal* primitives. For example, we assume that \(\mathtt{XOF}_{\mathtt{SM3}}(\mathsf{msg}, 8n)\) provides \(8n\)-bit (classical) security against (2nd) preimage attacks for all \(n \in \mathbb{Z}_+\) even though this is not the case in reality. In particular, we ignore the security flaws due to the Merkle-Damgård construction of SM3 [4]. These instantiations are made to conform the rules specified by NICCS and to facilitate performance comparisons among submitted algorithms. *The actual security strength of these instances may not reach the specified security level due to dedicated attacks on* SM3 *and its derived functions.* Eventually, the cryptographic functions described in Section 1.3 should be instantiated with secure hash functions and XOFs.

<!-- PDF page 38 -->

**Table 1.1:** \(\mathtt{CEDRUS}^{+}\mathtt{C}\) parameter sets

| Algorithm | \(n\) | \(h\) | \(d\) | \(a\) | \(k\) | \(a'\) | \(\mathbf{w}\) | \(z_b\) | \(\mathtt{len}\) | Classical Sec. (Bits) | Quantum Sec. (Bits) | SK Size (Bytes) | PK Size (Bytes) | Sig Size (Bytes) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| \(\mathtt{CEDRUS}^{+}\mathtt{C-160s}\) | 20 | 67 | 9 | 12 | 13 | 15 | \([32]^{2}\times[64]^{24}\) | 6 | 26 | 160 | 80 | 80 | 40 | 9460 |
| \(\mathtt{CEDRUS}^{+}\mathtt{C-160f}\) | 20 | 66 | 17 | 7 | 30 | 9 | \([8]^{2}\times[16]^{38}\) | 2 | 40 | 160 | 80 | 80 | 40 | 19812 |
| \(\mathtt{CEDRUS}^{+}\mathtt{C-256s}\) | 32 | 65 | 9 | 13 | 22 | 14 | \([32]\times[64]^{41}\) | 5 | 42 | 256 | 128 | 128 | 64 | 24104 |
| \(\mathtt{CEDRUS}^{+}\mathtt{C-256f}\) | 32 | 66 | 14 | 8 | 44 | 10 | \([8]^{2}\times[16]^{62}\) | 2 | 64 | 256 | 128 | 128 | 64 | 43548 |
| \(\mathtt{CEDRUS}^{+}\mathtt{C-384s}\) | 48 | 67 | 8 | 13 | 33 | 17 | \([16]^{94}\) | 8 | 94 | 384 | 192 | 192 | 96 | 61572 |
| \(\mathtt{CEDRUS}^{+}\mathtt{C-384f}\) | 48 | 64 | 12 | 10 | 55 | 12 | \([32]^{76}\) | 4 | 76 | 384 | 192 | 192 | 96 | 75988 |
| \(\mathtt{CEDRUS}^{+}\mathtt{C-512s}\) | 64 | 65 | 8 | 14 | 44 | 15 | \([32]^{101}\) | 7 | 101 | 512 | 256 | 256 | 128 | 98212 |
| \(\mathtt{CEDRUS}^{+}\mathtt{C-512f}\) | 64 | 67 | 11 | 11 | 59 | 12 | \([16]\times[32]^{101}\) | 3 | 102 | 512 | 256 | 256 | 128 | 121520 |

<!-- PDF page 39 -->

**Table 1.2:** Definition of the functions for \(\mathtt{CEDRUS}^{+}\mathtt{C-160}\) and \(\mathtt{CEDRUS}^{+}\mathtt{C-256}\)

| Function | Definition |
| --- | --- |
| \(\mathbf{PRF}_{\mathtt{MSG}}(\mathbf{SK}.\mathtt{prf}, \mathtt{optRand}, M)\) | \(\mathtt{Trunc}_n(\mathtt{SM3}(\mathbf{SK}.\mathtt{prf} \Vert \mathtt{optRand} \Vert M))\) |
| \(\mathbf{H}_{\mathtt{MSG}}(\mathbf{R}, \mathbf{PK}.\mathtt{seed}, \mathbf{PK}.\mathtt{root}, M, \mathtt{ctr})\) | \(\mathtt{XOF}_{\mathtt{SM3}}(\mathbf{R} \Vert \mathbf{PK}.\mathtt{seed} \Vert \mathbf{PK}.\mathtt{root} \Vert M \Vert \mathtt{ctr}, 8m)\) |
| \(\mathbf{H}_{\mathtt{Root}}(\mathbf{PK}.\mathtt{seed}, \mathrm{ADRS}, M)\) | \(\mathtt{Trunc}_n(\mathtt{SM3}(\mathbf{PK}.\mathtt{seed} \Vert \mathtt{toByte}(0, 64 - n) \Vert \mathrm{ADRS}^c \Vert M, 8n))\) |
| \(\mathbf{PRF}(\mathbf{PK}.\mathtt{seed}, \mathbf{SK}.\mathtt{seed}, \mathrm{ADRS})\) | \(\mathtt{Trunc}_n(\mathtt{SM3}(\mathbf{PK}.\mathtt{seed} \Vert \mathtt{toByte}(0, 64 - n) \Vert \mathrm{ADRS}^c \Vert \mathbf{SK}.\mathtt{seed}, 8n))\) |
| \(\mathbf{F}(\mathbf{PK}.\mathtt{seed}, \mathrm{ADRS}, M_1)\) | \(\mathtt{Trunc}_n(\mathtt{SM3}(\mathbf{PK}.\mathtt{seed} \Vert \mathtt{toByte}(0, 64 - n) \Vert \mathrm{ADRS}^c \Vert M_1, 8n))\) |
| \(\mathbf{H}(\mathbf{PK}.\mathtt{seed}, \mathrm{ADRS}, M_2)\) | \(\mathtt{Trunc}_n(\mathtt{SM3}(\mathbf{PK}.\mathtt{seed} \Vert \mathtt{toByte}(0, 64 - n) \Vert \mathrm{ADRS}^c \Vert M_2, 8n))\) |
| \(\mathbf{T}_{l}(\mathbf{PK}.\mathtt{seed}, \mathrm{ADRS}, M)\) | \(\mathtt{Trunc}_n(\mathtt{SM3}(\mathbf{PK}.\mathtt{seed} \Vert \mathtt{toByte}(0, 64 - n) \Vert \mathrm{ADRS}^c \Vert M, 8n))\) |

<!-- PDF page 40 -->

**Table 1.3:** Definition of the functions for \(\mathtt{CEDRUS}^{+}\mathtt{C-384}\) \(\mathtt{CEDRUS}^{+}\mathtt{C-512}\)

| Function | Definition |
| --- | --- |
| \(\mathbf{PRF}_{\mathtt{MSG}}(\mathbf{SK}.\mathtt{prf}, \mathtt{optRand}, M)\) | \(\mathtt{XOF}_{\mathtt{SM3}}(\mathbf{SK}.\mathtt{prf} \Vert \mathtt{optRand} \Vert M, 8n)\) |
| \(\mathbf{H}_{\mathtt{MSG}}(\mathbf{R}, \mathbf{PK}.\mathtt{seed}, \mathbf{PK}.\mathtt{root}, M, \mathtt{ctr})\) | \(\mathtt{XOF}_{\mathtt{SM3}}(\mathbf{R} \Vert \mathbf{PK}.\mathtt{seed} \Vert \mathbf{PK}.\mathtt{root} \Vert M \Vert \mathtt{ctr}, 8m)\) |
| \(\mathbf{H}_{\mathtt{Root}}(\mathbf{PK}.\mathtt{seed}, \mathrm{ADRS}, M)\) | \(\mathtt{XOF}_{\mathtt{SM3}}(\mathbf{PK}.\mathtt{seed} \Vert \mathrm{ADRS} \Vert M, 8n)\) |
| \(\mathbf{PRF}(\mathbf{PK}.\mathtt{seed}, \mathbf{SK}.\mathtt{seed}, \mathrm{ADRS})\) | \(\mathtt{XOF}_{\mathtt{SM3}}(\mathbf{PK}.\mathtt{seed} \Vert \mathrm{ADRS} \Vert \mathbf{SK}.\mathtt{seed}, 8n)\) |
| \(\mathbf{F}(\mathbf{PK}.\mathtt{seed}, \mathrm{ADRS}, M_1)\) | \(\mathtt{XOF}_{\mathtt{SM3}}(\mathbf{PK}.\mathtt{seed} \Vert \mathrm{ADRS} \Vert M_1, 8n)\) |
| \(\mathbf{H}(\mathbf{PK}.\mathtt{seed}, \mathrm{ADRS}, M_2)\) | \(\mathtt{XOF}_{\mathtt{SM3}}(\mathbf{PK}.\mathtt{seed} \Vert \mathrm{ADRS} \Vert M_2, 8n)\) |
| \(\mathbf{T}_{l}(\mathbf{PK}.\mathtt{seed}, \mathrm{ADRS}, M)\) | \(\mathtt{XOF}_{\mathtt{SM3}}(\mathbf{PK}.\mathtt{seed} \Vert \mathrm{ADRS} \Vert M, 8n)\) |

<!-- PDF page 41 -->

## Chapter 2 Design Rationale

The SPHINCS<sup>+</sup> framework provides the underlying architecture for modern quantum resistant stateless hash-based signatures. Notable examples include the NIST standard SLH-DSA [5] and its recent variants [6, 3, 2, 7]. We extend the hypertree structure that underlies the SPHINCS<sup>+</sup> framework by allowing trees of different heights to appear on different layers, and we plug generalized hash-based one-time signatures with chains of different lengths into the hypertree. Moreover, we optimize the few time signatures based on the forced pruning technique. These optimizations lead to enlarged design space, opening up the possibility for finer-grained trade-offs. This chapter gives the rationale behind the building blocks (including the inhomogeneous \(\mathtt{WOTS}^{\mathtt{C}}\) one-time signature), and the \(\mathtt{CEDRUS}^{+}\mathtt{C}\) hypertree framework.

### 2.1 Notations and Preliminaries

For a finite set \(\mathbb{G}\), the number of elements in \(\mathbb{G}\) is denoted by \(\lvert\mathbb{G}\rvert\). We use \(\mathbb{Z}_+\) to denote the set of all positive integers and let \(\mathbb{N} = \mathbb{Z}_+ \cup \{0\}\). The set of real numbers is denoted by \(\mathbb{R}\). Let \(\mathbb{F}_2 = \{0, 1\}\) be the binary field and \(\mathbb{F}_2^{8n}\) be the set of all \(n\)-byte strings. For a positive integer \(w\), \([w]\) is defined to be the set \(\{0, \cdots, w-1\}\). The Cartesian product of two sets \(\mathbb{A}\) and \(\mathbb{B}\) is represented by \(\mathbb{A} \times \mathbb{B}\). For \(\mathbf{w} = (w_0, \cdots, w_{l-1}) \in \mathbb{Z}_+^l\), the set \([w_0] \times \cdots \times [w_{l-1}]\) is abbreviated as \(\prod_{j=0}^{l-1} [w_j]\). When \(w_0 = \cdots = w_{l-1} = w\), \(\prod_{j=0}^{l-1} [w_j] = [w]^l\). For \(i \in \mathbb{N}\) and \(m \in \mathbb{Z}_+\), \(\mathtt{Bin}(i, m)\) is the \(m\)-bit binary representation of \(i\). For example, \(\mathtt{Bin}(5, 8) =\) `00000101`. Let \(x\) be a binary string, \(\mathtt{Int}(x)\) denotes the unsigned integer it represents.

**Definition 1.** Let \(\mathbf{a} = (a_0, \cdots, a_{l-1})\) and \(\mathbf{b} = (b_0, \cdots, b_{l-1})\) be elements in \(\mathbb{N}^l\). Then, \(\mathbf{a}\) and \(\mathbf{b}\) are comparable if \(a_i \le b_i\) for all \(i \in \{0, \cdots, l-1\}\) or \(b_i \le a_i\) for all \(i \in \{0, \cdots, l-1\}\). A set \(\mathbb{A} \subseteq \mathbb{N}^l\) is incomparable if \(\lvert\mathbb{A}\rvert = 1\) or any two different elements in \(\mathbb{A}\) are incomparable and a function \(f : \mathbb{F}_2^{8n} \to \mathbb{B} \subseteq \mathbb{N}^l\) is incomparable if \(f(\mathbb{F}_2^{8n}) \subseteq \mathbb{B}\) is incomparable.

**Definition 2.** A set \(\mathbb{D} \subseteq \mathbb{R}^n\) is convex if for any \((x, y) \in \mathbb{D} \times \mathbb{D}\) and \(0 \le \lambda \le 1\), \(\lambda x + (1-\lambda)y \in \mathbb{D}\). Let \(f : \mathbb{D} \to \mathbb{R}\) be a real-valued function defined over a convex set \(\mathbb{D}\). \(f\) is called a convex function if for any \((x, y) \in \mathbb{D} \times \mathbb{D}\) and \(0 \le \lambda \le 1\), \(f(\lambda x + (1-\lambda)y) \le \lambda f(x) + (1-\lambda)f(y)\).

**Theorem 1 (Jensen's Inequality).** Let \(f : \mathbb{R} \to \mathbb{R}\) be a convex function. For any \((x_0, \cdots, x_{d-1}) \in \mathbb{R}^d\), and \((\lambda_0, \cdots, \lambda_{d-1}) \in \mathbb{R}_+^d\) with \(\sum_{i=0}^{d-1} \lambda_i = 1\),

\[
f\left(\sum_{i=0}^{d-1} \lambda_i x_i\right) \le \sum_{i=0}^{d-1} \lambda_i f(x_i),
\]

<!-- PDF page 42 -->

and the equality holds if and only if \(x_0 = \cdots = x_{d-1}\).

**Lemma 1.** Let \(x_0, \cdots, x_{d-1}\) be positive integers with \(x_0 \le x_1 \le \cdots \le x_{d-1}\) and \(x_0 + \cdots + x_{d-1} = h\). If \(\lvert x_i - x_j\rvert \le 1\) for any \((i, j) \in [d] \times [d]\), then \(x_0 = \cdots = x_{d-k-1} = \lfloor \frac{h}{d} \rfloor\) and \(x_{d-k} = \cdots = x_{d-1} = \lceil \frac{h}{d} \rceil\), where \(k = h - d \cdot \lfloor \frac{h}{d} \rfloor\).

*Proof.* See [2].

**Definition 3.** For given positive integers \(A\) and \(l\), we define the notation

\[
\left\langle \frac{A}{l} \right\rangle = \min_{\substack{(x_0, \cdots, x_{l-1}) \in \mathbb{Z}_+^l \\ x_0 + \cdots + x_{l-1} = A}} \sum_{i=0}^{l-1} 2^{x_i}.
\]

**Lemma 2.** For given positive integers \(A\) and \(l\),

\[
\left\langle \frac{A}{l} \right\rangle = \min_{\substack{(x_0, \cdots, x_{l-1}) \in \mathbb{Z}_+^l \\ x_0 + \cdots + x_{l-1} = A}} \sum_{i=0}^{l-1} 2^{x_i} = (l - k) \cdot 2^{\lfloor A/l \rfloor} + k \cdot 2^{\lceil A/l \rceil},
\]

where \(k = A - l \cdot \lfloor \frac{A}{l} \rfloor\). That is, \(\sum_{i=0}^{l-1} 2^{x_i}\) reaches its minimum when \((l - k)\) \(x_i\)'s take on the value \(\lfloor \frac{A}{l} \rfloor\), and \(k\) \(x_i\)'s take on the value \(\lceil \frac{A}{l} \rceil\).

*Proof.* See [2].

### 2.2 The Inhomogeneous \(\mathtt{WOTS}^{\mathtt{C}}\) One-time Signature

Since in our framework, messages to be signed by a one-time signature scheme are typically the roots of certain hash trees, we restrict the message space of a one-time signature to be \(\mathbb{B}^n\), i.e., the set of all \(n\)-byte strings. In addition, we present the construction using hash functions modeled as random oracles. We note, however, that modern hash-based one-time signatures rely on the so-called tweakable hash functions, and we expect all of our results to naturally carry over to that setting as well.

Let \(\mathsf{H} : \mathbb{F}_2^* \to \mathbb{F}_2^{8n}\) be a random oracle, \(z_b\) be a non-negative integer, \(\mathtt{len} \in \mathbb{Z}_+\), and \(\mathbf{w} = (w_0, \cdots, w_{\mathtt{len}-1}) \in \mathbb{Z}_+^{\mathtt{len}}\), such that \(\log_2 w_i \in \mathbb{N}\), and \(\log_2 w_0 + \cdots + \log_2 w_{\mathtt{len}-1} = 8n - z_b\). Then, we can construct a one-time signature scheme

\[
\mathsf{OTS}[\mathsf{H}, \mathbb{F}_2^{8n}, z_b, \mathtt{len}, \mathbf{w} = (w_0, \cdots, w_{l-1})] = (\mathsf{Gen}, \mathsf{Sign}, \mathsf{Ver})
\]

as follows the following construction.

**Construction 1.** \(\Phi = \mathsf{OTS}[\mathsf{H}, \mathbb{F}_2^{8n}, z_b, \mathtt{len}, \mathbf{w} = (w_0, \cdots, w_{l-1})] = (\mathsf{Gen}, \mathsf{Sign}, \mathsf{Ver})\) is a one-time signature scheme with message space \(\mathbb{F}_2^{8n}\) such that

- \((\mathsf{sk}, \mathsf{pk}) \leftarrow \mathsf{Gen}(1^{8n})\):
  - For \(i \in [\mathtt{len}]\): \(\mathsf{sk}_i \xleftarrow{\$} \mathbb{F}_2^{8n}\), \(\mathsf{pk}_i \leftarrow \mathsf{H}^{w_i - 1}(\mathsf{sk}_{\mathsf{i}})\)
  - \(\mathsf{sk} := (\mathsf{sk}_0, \cdots, \mathsf{sk}_{\mathtt{len}-1})\), \(\mathsf{pk} := (\mathsf{pk}_0, \cdots, \mathsf{pk}_{\mathtt{len}-1})\)
- \(\sigma \leftarrow \mathsf{Sign}(\mathsf{sk}, \mathsf{m})\):

<!-- PDF page 43 -->

  - Find \(\mathtt{ctr}\) such that \(\mathtt{leadingBits}(\mathsf{m}', z_b) = 0^{z_b}\) and \(\mathtt{IntSeq}_{\mathbf{w}}(\mathtt{trailingBits}(\mathsf{m}', 8n - z_b)) \in \mathcal{C}_{\mathsf{s}}\left(\prod_{j=0}^{l-1} [w_j]\right)\), where \(\mathsf{m}' \leftarrow \mathsf{H}(\mathtt{ctr} \Vert \mathsf{m})\) and \(\mathsf{s} = \left\lfloor \frac{(w_0 - 1) + \cdots + (w_{\mathtt{len}-1} - 1)}{2} \right\rfloor\)
  - \(x := (x_0, \cdots, x_{\mathtt{len}-1}) \leftarrow \mathtt{IntSeq}_{\mathbf{w}}(\mathtt{trailingBits}(\mathsf{m}', 8n - z_b))\)
  - For \(i \in [\mathtt{len}]\): \(\sigma_i \leftarrow \mathsf{H}^{x_i}(\mathsf{sk}_i)\)
  - \(\sigma := (\mathtt{ctr}, \sigma_0, \cdots, \sigma_{\mathtt{len}-1}) \in \mathbb{N} \times [w_0] \times \cdots \times [w_{\mathtt{len}-1}]\)
- \(b \leftarrow \mathsf{Ver}(\mathsf{pk}, \mathsf{m}, \sigma)\):
  - \((\mathtt{ctr}, y_0, \cdots, y_{\mathtt{len}-1}) \leftarrow \sigma\)
  - \(\mathsf{m}' \leftarrow \mathsf{H}(\mathtt{ctr} \Vert \mathsf{m})\)
  - \(x = (x_0, \cdots, x_{\mathtt{len}-1}) \leftarrow \mathtt{IntSeq}_{\mathbf{w}}(\mathtt{trailingBits}(\mathsf{m}', 8n - z_b))\)
  - For \(i \in [\mathtt{len}]\): \(\mathsf{pk}'_i \leftarrow \mathsf{H}^{w_i - 1 - x_i}(y_i)\)
  - \(b := (\mathsf{pk}_0 = \mathsf{pk}'_0) \wedge \cdots \wedge (\mathsf{pk}_{\mathtt{len}-1} = \mathsf{pk}'_{\mathtt{len}-1})\)

Note that in existing one-time signatures employed in hash-based signature schemes [5, 3, 8, 6], \(w_0 = \cdots = w_{l-1} = w\), that is, the virtual hash chains produced by the schemes are of the same length. However, we emphasize that the security proofs for one-time signature schemes based on hash chains with the same length naturally carry over to the general case where \((w_0, \cdots, w_{l-1})\) can take any value in \(\mathbb{Z}_+^{\mathtt{len}}\). Allowing chains with different lengths enlarges the design space, potentially leading to improved signature size, signing and verification performance.

Let \(\mathfrak{C}_{\mathsf{Sign}}(\Phi)\), \(\mathfrak{C}_{\mathsf{Ver}}(\Phi)\), and \(\mathfrak{C}_{\mathsf{Size}}(\Phi)\) denote the signing cost, verification cost, and signature size of \(\Phi\), respectively. According to Construction 1, we have the following estimation

\[
\begin{cases}
\mathfrak{C}_{\mathsf{Size}}(\Phi) = n_{\mathtt{ctr}}^{\mathtt{OTS}} + \mathtt{len} \cdot n \\
\mathfrak{C}_{\mathsf{Sign}}(\Phi) = \dfrac{2^{z_b} \cdot \prod_{j=0}^{\mathtt{len}-1} w_j}{\left\lvert \mathcal{C}_{\mathsf{s}}\left(\prod_{j=0}^{l-1} [w_j]\right) \right\rvert} + \left\lfloor \dfrac{(w_0 - 1) + \cdots + (w_{\mathtt{len}-1} - 1)}{2} \right\rfloor + \mathtt{len} \\
\mathfrak{C}_{\mathsf{Ver}}(\Phi) = \left\lceil \dfrac{(w_0 - 1) + \cdots + (w_{\mathtt{len}-1} - 1)}{2} \right\rceil
\end{cases}
\tag{2.1}
\]

where the unit for \(\mathfrak{C}_{\mathsf{Sign}}(\Psi)\) and \(\mathfrak{C}_{\mathsf{Ver}}(\Psi)\) is the number of hash function evaluations and the unit for \(\mathfrak{C}_{\mathsf{Size}}(\Psi)\) is the number of bytes.

### 2.3 The \(\mathtt{CEDRUS}^{+}\mathtt{C}\) Hypertree

The structure of the \(\mathtt{CEDRUS}^{+}\mathtt{C}\) virtual hypertree is described in Section 1.4. In our scheme, the height of the `XMSS` trees in layer \(i\) of the \(d\)-layer hypertree is \(h_i\), while in existing hash-based signature schemes, \(h_0 = \cdots = h_{d-1}\). In short, we allow trees in different layers to be of different heights (but trees in the same layer are of the same height), which enlarges the design space. Let \(\mathfrak{C}_{\mathsf{Sign}}(\Psi)\), \(\mathfrak{C}_{\mathsf{Ver}}(\Psi)\), and \(\mathfrak{C}_{\mathsf{Size}}(\Psi)\) denotes the signing cost, verification cost, and signature size of \(\Psi\) respectively for the hypertree signature described in Section 1.8. Then, we have the following estimation

\[
\begin{cases}
\mathfrak{C}_{\mathsf{Size}}(\Psi) = d \cdot (n_{\mathtt{ctr}}^{\mathtt{OTS}} + \mathtt{len} \cdot n) + h \cdot n \\
\mathfrak{C}_{\mathsf{Sign}}(\Psi) = d \cdot \left(2^{z_b} + \left\lfloor \dfrac{(w_0 - 1) + \cdots + (w_{l-1} - 1)}{2} \right\rfloor + l\right) + (2^{h_0} - 1) + \cdots + (2^{h_{d-1}} - 1) \\
\mathfrak{C}_{\mathsf{Ver}}(\Psi) = d \cdot \left(\left\lceil \dfrac{(w_0 - 1) + \cdots + (w_{l-1} - 1)}{2} \right\rceil\right) + h
\end{cases}
\tag{2.2}
\]

<!-- PDF page 44 -->

where the unit for \(\mathfrak{C}_{\mathsf{Sign}}(\Psi)\) and \(\mathfrak{C}_{\mathsf{Ver}}(\Psi)\) is the number of hash function evaluations and the unit for \(\mathfrak{C}_{\mathsf{Size}}(\Psi)\) is the number of bytes. For a given value of \((n_{\mathtt{ctr}}^{\mathtt{OTS}}, n_{\mathtt{ctr}}^{\mathtt{FTS}}, \mathtt{len}, \mathbf{w}, h, d, n, z_b)\), according to Lemma 2 and Equation (2.2), setting \(h_0 = \cdots = h_{k-1} = \lceil \frac{h}{d} \rceil\) and \(h_k = \cdots = h_{d-1} = \lfloor \frac{h}{d} \rfloor\) minimizes \(\mathfrak{C}_{\mathsf{Sign}}(\Psi)\), i.e., there is in essence a unique optimal value for \((h_0, \cdots, h_{d-1})\). Note that we choose \(h_0 = \cdots = h_{k-1} = \lceil \frac{h}{d} \rceil\) rather \(h_0 = \cdots = h_{k-1} = \lfloor \frac{h}{d} \rfloor\) since it leads to better performance for \(\mathtt{CEDRUS}^{+}\mathtt{C}\) key generation.

<!-- PDF page 45 -->

## Chapter 3 Security Analysis

### 3.1 Security Reduction

Since the one-time signature scheme and the `XMSS` trees with different heights do not affect the security proof given in [3], we refer the reader to [3] for the security reduction.

### 3.2 Concrete Security

We focus on our security analysis on the case where an attacker forges a \(\mathtt{CEDRUS}^{+}\mathtt{C}\) signature by forging a \(\mathtt{FORS}^{+}\mathtt{C}\) few-time signature for a unsigned message based on the information released as part of many \(\mathtt{CEDRUS}^{+}\mathtt{C}\) signatures issued previously without computing a (2nd) preimage of the underlying hash functions. Other strategies of generating a forgery are either covered by the existing analysis of the SPHINCS<sup>+</sup> framework or have a trivial complexity of about \(\mathcal{O}(2^{8n})\).

Let \(q_{\mathtt{sig}}\) be the number of signing queries overall. Then, the probability that a given `PORS+FP` instance is used exactly \(q\) times is about

\[
\phi(q) = \binom{q_{\mathtt{sig}}}{q} \left(1 - \frac{1}{2^h}\right)^{q_{\mathtt{sig}} - q} \left(\frac{1}{2^h}\right)^q .
\tag{3.1}
\]

Let \(p_{\mathtt{Succ}}^{\mathtt{FTS}}(q)\) be the probability that any given \(q\) signing queries of a specific \(\mathtt{FORS}^{+}\mathtt{C}\) instance can be used to successfully produce a forgery. Then, the probability \(p_{\mathtt{Succ}}(q_{\mathtt{sig}})\) of successfully producing a \(\mathtt{CEDRUS}^{+}\mathtt{C}\) signature with \(q_{\mathtt{sig}}\) signing queries is about

\[
p_{\mathtt{Succ}}(q_{\mathtt{sig}}) = \sum_{q=0}^{q_{\mathtt{sig}}} \binom{q_{\mathtt{sig}}}{q} \left(1 - \frac{1}{2^h}\right)^{q_{\mathtt{sig}} - q} \left(\frac{1}{2^h}\right)^q p_{\mathtt{Succ}}^{\mathtt{FTS}}(q),
\tag{3.2}
\]

where \(p_{\mathtt{Succ}}^{\mathtt{FTS}}(q) = \left(1 - \left(1 - \frac{1}{2^a}\right)^q\right)^k \cdot \frac{1}{2^{a'}}\).

<!-- PDF page 46 -->

<!-- blank page -->

<!-- PDF page 47 -->

## Chapter 4

## Performance Analysis

In this chapter, we analyze the performance of our design, implement instances with the parameter sets defined in Section 1.11, and report on benchmark results.

### 4.1 Theoretical Performance Analysis

A \(\mathtt{CEDRUS}^{+}\mathtt{C}\) signature contains an \(n\)-byte randomizer, an \((n^{\mathtt{FTS}}_{\mathtt{ctr}} + k \cdot (a+1) \cdot n)\)-byte \(\mathtt{FORS}^{+}\mathtt{C}\) signature, \(d\) \((n^{\mathtt{OTS}}_{\mathtt{ctr}} + \mathtt{len} \cdot n)\)-byte \(\mathtt{WOTS}^{\mathtt{C}}\) signatures, and \(h\) \(n\)-byte authentication nodes. Therefore, the total size of a \(\mathtt{CEDRUS}^{+}\mathtt{C}\) signature is

\[
n + (n^{\mathtt{FTS}}_{\mathtt{ctr}} + k \cdot (a+1) \cdot n) + d \cdot (n^{\mathtt{OTS}}_{\mathtt{ctr}} + \mathtt{len} \cdot n) + h \cdot n \tag{4.1}
\]

bytes in length. Next, we analyze the performances of key generation, signing, and verification in terms of the number of hash function calls.

**Key Generation Performance.** The complexity of key generation is dominated by the complexity of computing the root of the top-level \(\mathtt{XMSS}\) tree (Line 3 of Algorithm 16). Let \(\mathfrak{C}_{\mathtt{xmssNode}}(z)\) be the number of hash function evaluations of

\[
\mathtt{xmssNode}(\mathbf{SK}.\mathtt{seed}, i, z, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS}).
\]

Then, according to Algorithm 7, we have

\[
\begin{cases}
\mathfrak{C}_{\mathtt{xmssNode}}(z) = 2\mathfrak{C}_{\mathtt{xmssNode}}(z-1) + 1 \\
\mathfrak{C}_{\mathtt{xmssNode}}(0) = \mathtt{len} + (w_0 - 1) + \cdots + (w_{\mathtt{len}-1} - 1) + 1 = w_0 + \cdots + w_{\mathtt{len}-1} + 1
\end{cases} \tag{4.2}
\]

Solving the recurrence given by Equation (4.2) gives \(\mathfrak{C}_{\mathtt{xmssNode}}(z) = 2^z \cdot \mathfrak{C}_{\mathtt{xmssNode}}(0) + 2^z - 1\). Therefore, it requires about

\[
(w_0 + \cdots + w_{\mathtt{len}-1} + 2) \cdot 2^{h_{d-1}} - 1 \tag{4.3}
\]

hash function evaluations.

**Signing Performance.** The \(\mathtt{CEDRUS}^{+}\mathtt{C}\) signing process involves about \(2^{a'}\) hash function call to compute the initial \(\mathtt{digest}\), one \(\mathtt{FORS}^{+}\mathtt{C}\) signing operation, one call to \(\mathtt{pkFromSig}_{\mathtt{FORS}}()\) to compute the root of the \(\mathtt{FORS}\) tree (Algorithm 15), \(d\) \(\mathtt{WOTS}^{\mathtt{C}}\) signing operations, the computation of \(h\) authentication nodes, and \(d-1\) calls to \(\mathtt{pkFromSig}_{\mathtt{XMSS}}()\) to compute the roots of the \(\mathtt{XMSS}\) trees (Algorithm 9), requiring \(h\) hash evaluations in total.

<!-- PDF page 48 -->

Let us first investigate the complexity of one \(\mathtt{FORS}\) signing operation. It includes \(k\) hash evaluations for generating the \(k\) secret \(n\)-byte elements, \(k \cdot (\mathfrak{C}_{\mathtt{FTSNode}}(0) + \cdots + \mathfrak{C}_{\mathtt{FTSNode}}(a-1)) = k \cdot (3 \cdot 2^a - a - 3)\) hash evaluations to compute the authentication nodes, where \(\mathfrak{C}_{\mathtt{FTSNode}}(0) = 2\), and \(\mathfrak{C}_{\mathtt{FTSNode}}(z) = 2\mathfrak{C}_{\mathtt{FTSNode}}(z-1) + 1\), In short,

\[
\mathfrak{C}_{\mathtt{FTS}}(t, k) = k + k \cdot (3 \cdot 2^a - a - 3)
\]

To generate one \(\mathtt{WOTS}^{\mathtt{C}}\) signature, it takes about

\[
\mathfrak{C}_{\mathtt{Sign}_{\mathtt{OTS}}}(z_b, \mathbf{w}, \mathtt{len}) = \frac{2^{z_b} \cdot \prod_{j=0}^{\mathtt{len}-1} w_j}{\left\lvert \mathcal{C}_{\mathtt{s}} \left( \prod_{j=0}^{\mathtt{len}-1} [w_j] \right) \right\rvert} + \left\lfloor \frac{(w_0 - 1) + \cdots + (w_{\mathtt{len}-1} - 1)}{2} \right\rfloor + \mathtt{len} \tag{4.4}
\]

hash evaluations. Let \(\mathfrak{C}_{\mathtt{xmssAuth}}(h_i)\) be the number of hash evaluations required to compute the authentication nodes of an \(\mathtt{XMSS}\) tree with height \(h_i\). Then,

\[
\begin{aligned}
\mathfrak{C}_{\mathtt{xmssAuth}}(h_i) &= \mathfrak{C}_{\mathtt{xmssNode}}(0) + \cdots + \mathfrak{C}_{\mathtt{xmssNode}}(h_i - 1) \\
&= (\mathfrak{C}_{\mathtt{xmssNode}}(0) \cdot 2^0 + 2^0 - 1) + \cdots + (\mathfrak{C}_{\mathtt{xmssNode}}(0) \cdot 2^{h_i - 1} + 2^{h_i - 1} - 1) \\
&= \mathfrak{C}_{\mathtt{xmssNode}}(0) \cdot (2^{h_i} - 1) + (2^{h_i} - 1) - h_i .
\end{aligned} \tag{4.5}
\]

Consequently, the signing process takes about \(z^{a'} + \mathfrak{C}_{\mathtt{FTS}}(t, k) + d \cdot \mathfrak{C}_{\mathtt{Sign}_{\mathtt{OTS}}}(z_b, \mathbf{w}, \mathtt{len}) + \sum_{i=0}^{d-1} \mathfrak{C}_{\mathtt{xmssAuth}}(h_i) + h\), which is

\[
1 + \mathfrak{C}_{\mathtt{FTS}}(t, k) + d \cdot \mathfrak{C}_{\mathtt{Sign}_{\mathtt{OTS}}}(z_b, \mathbf{w}, \mathtt{len}) + (\mathfrak{C}_{\mathtt{xmssNode}}(0) + 1) \left( \left( \sum_{i=0}^{d-1} 2^{h_i} \right) - d \right)
\]

hash evaluations to generate one \(\mathtt{CEDRUS}^{+}\mathtt{C}\) signature.

**Verification Performance.** Verification involves one hash call to compute the initial \(\mathtt{digest}\). One call to \(\mathtt{pkFromSig}_{\mathtt{PORS}}()\), which requires \(k \cdot a + 1\) hash function calls. One call to \(\mathtt{verify}_{\mathtt{HT}}()\), which requires \(\left\lceil \frac{(w_0 - 1) + \cdots + (w_{l-1} - 1)}{2} \right\rceil \cdot d + h\) hash function calls. It takes

\[
1 + (k \cdot a + 1) + \left( \left\lceil \frac{(w_0 - 1) + \cdots + (w_{l-1} - 1)}{2} \right\rceil \cdot d + h \right) \tag{4.6}
\]

hash evaluations to verify one \(\mathtt{CEDRUS}^{+}\mathtt{C}\) signature.

### 4.2 Implementations and Benchmarks

We implement the \(\mathtt{CEDRUS}^{+}\mathtt{C}\) instances for the defined parameter sets given in Section 1.11, the theoretical analysis are listed in Table 4.1, and the benchmark resulting cycle counts are listed in Table 4.2. All of the results are obtained from running our codes compiled with `gcc-11.4.0-O3-march=native-fomit-frame-pointer-flto` on a `Ubuntu 22.04` machine with `Intel Core i5-1135G7` CPU and 16GB RAM. It should be noted that, in the AVX2-optimized implementation, we did not optimize the hash function itself. Instead, we still use the reference hash implementation provided in the official `API_PKC.zip`.

<!-- PDF page 49 -->

**Table 4.1:** A theoretical analysis of the performance of the proposed signature algorithms

| Scheme | PK Size (Bytes) | SK Size (Bytes) | Signature Size (Bytes) | Signing (#Hash call) | Verification (#Hash call) |
| --- | --- | --- | --- | --- | --- |
| \(\mathtt{CEDRUS}^{+}\mathtt{C\text{-}160s}\) | 40 | 80 | 9460 | 2982293 | 7320 |
| \(\mathtt{CEDRUS}^{+}\mathtt{C\text{-}160f}\) | 40 | 80 | 19812 | 171917 | 5271 |
| \(\mathtt{CEDRUS}^{+}\mathtt{C\text{-}256s}\) | 64 | 128 | 24104 | 4372282 | 12137 |
| \(\mathtt{CEDRUS}^{+}\mathtt{C\text{-}256f}\) | 64 | 128 | 43548 | 420735 | 7071 |
| \(\mathtt{CEDRUS}^{+}\mathtt{C\text{-}384s}\) | 96 | 192 | 61572 | 5404287 | 6170 |
| \(\mathtt{CEDRUS}^{+}\mathtt{C\text{-}384f}\) | 96 | 192 | 75988 | 1443366 | 14806 |
| \(\mathtt{CEDRUS}^{+}\mathtt{C\text{-}512s}\) | 128 | 256 | 98212 | 9870244 | 13254 |
| \(\mathtt{CEDRUS}^{+}\mathtt{C\text{-}512f}\) | 128 | 256 | 121520 | 2864976 | 18079 |

**Table 4.2:** Benchmark results for the proposed signature algorithms

| Scheme | Key Generation (cycles) | Signing (cycles) | Verification (cycles) |
| --- | --- | --- | --- |
| \(\mathtt{CEDRUS}^{+}\mathtt{C\text{-}160s}\) | 388159854 | 5662176265 | 13854844 |
| \(\mathtt{CEDRUS}^{+}\mathtt{C\text{-}160f}\) | 9589574 | 335982300 | 9933422 |
| \(\mathtt{CEDRUS}^{+}\mathtt{C\text{-}256s}\) | 648678701 | 8571327336 | 23407959 |
| \(\mathtt{CEDRUS}^{+}\mathtt{C\text{-}256f}\) | 31210035 | 828798346 | 14153012 |
| \(\mathtt{CEDRUS}^{+}\mathtt{C\text{-}384s}\) | 2173686251 | 30660833296 | 36546386 |
| \(\mathtt{CEDRUS}^{+}\mathtt{C\text{-}384f}\) | 437706919 | 8255806101 | 83467954 |
| \(\mathtt{CEDRUS}^{+}\mathtt{C\text{-}512s}\) | 4698544997 | 57195162603 | 77392325 |
| \(\mathtt{CEDRUS}^{+}\mathtt{C\text{-}512f}\) | 1185188692 | 16533946409 | 104828018 |

<!-- PDF page 50 -->

<!-- blank page -->

<!-- PDF page 51 -->

## Chapter 5

## Feature Overview

In this chapter, we summarize the new techniques employed in our design for improving the cost and performance of stateless hash-based signature schemes. Also, we discuss the advantages and limitations of the \(\mathtt{CEDRUS}^{+}\mathtt{C}\) hash-based signature scheme.

### 5.1 Techniques for Improving the \(\mathtt{SPHINCS}^{+}\) Framework

The \(\mathtt{SPHINCS}^{+}\) framework provides the underlying architecture for modern quantum resistant stateless hash-based signatures. Notable examples include the NIST standard SLH-DSA and its recent variants such as \(\mathtt{SPHINCS}\text{-}\alpha\) and \(\mathtt{SPHINCS}^{+}\mathtt{C}\). We extend the hypertree structure that underlies the \(\mathtt{SPHINCS}^{+}\) framework by allowing trees of different heights to appear on different layers, and we plug generalized hash-based one-time signatures with chains of different lengths into the hypertree. These techniques lead to enlarged design space, opening up the possibility for finer-grained trade-offs.

**The \(\mathtt{CEDRUS}^{+}\mathtt{C}\) Hypertree.** We further extend the hypertree structure of \(\mathtt{SPHINCS}^{+}\) and its variants by allowing the Merkle-like trees in different layers to have different heights. Let \(h > 0\) be the total height and \(d\) be the number of layers such that \(h = h_0 + \cdots + h_{d-1}\), where \(h_i > 0\) is the height of the trees in the \(i\)-th layer of the extended hypertree. For a given \(h\), we show that in essence there is a unique choice of \((h_0, \cdots, h_{d-1})\) that optimizes the performance.

**One-time Signatures.** We generalize the one-time signatures based on hash chains with chains of different lengths, and the resulting design is named as *inhomogeneous* hash-chain-based one-time signatures. In particular, we propose an *inhomogeneous* hash-chain-based one-time signature scheme based on \(\mathtt{WOTS}^{\mathtt{C}}\) Simply plugging the inhomogeneous one-time signatures into \(\mathtt{SPHINCS}^{+}\) and its variants leads to size and signing and verification speed improvements.

### 5.2 Advantages and Limitations

The advantages and limitations of \(\mathtt{CEDRUS}^{+}\mathtt{C}\) can be summarized as follows. It is widely regarded as one of the most conservative designs among post-quantum signature schemes, yet it comes with the inefficiencies in terms of signature size and speed. Below, we examine

<!-- PDF page 52 -->

its advantages and limitations in greater detail.

**Minimal Security Assumptions.** Unlike other post-quantum cryptographic schemes, including both signature and public-key encryption designs, \(\mathtt{CEDRUS}^{+}\mathtt{C}\) does not rely on any newly introduced intractability assumption. Its security is based solely on well-studied assumptions regarding the underlying hash function. While any practical signature scheme supporting arbitrary-length input requires a secure hash function, \(\mathtt{CEDRUS}^{+}\mathtt{C}\) offers an added layer of robustness: even a collision attack on the hash function does not compromise its security. This is a notable advantage in light of successful collision attacks against algorithms such as `MD5` and `SHA-1`, especially considering that second-preimage resistance remains unbroken for `MD5`. Furthermore, the cryptographic community has developed a solid understanding of (exact) hash-function security, particularly following the recent `SHA3` competition. This stands in contrast to the relatively novel mathematical problems employed in other branches of post-quantum cryptography. Although some of those problems have been known for a long time, accurately estimating the hardness of solving concrete instances remains far less mature.

**Small key sizes.** An additional advantage of \(\mathtt{CEDRUS}^{+}\mathtt{C}\) lies in its compact key sizes, particularly that of the public key. In many practical applications where certificates or certificate chains are routinely exchanged. The small public key size of \(\mathtt{CEDRUS}^{+}\mathtt{C}\) thus translates into tangible savings in bandwidth and storage in such deployment scenarios.

**Signature size and speed.** The primary drawback of \(\mathtt{CEDRUS}^{+}\mathtt{C}\) lies in its signing speed and signature size: it is not designed to compete as the fastest or most compact signature scheme. Nevertheless, the framework offers a wide range of possible trade-offs, allowing parameters to be adjusted as long as at least one of the two limitations – moderately slow signing or moderately large signatures – can be accommodated. Moreover, \(\mathtt{CEDRUS}^{+}\mathtt{C}\) is fairly efficient in signature verification, a feature that makes it well-suited for application scenarios such as secure software updates, where verification performance is often more critical than signing speed.

<!-- PDF page 53 -->

## Bibliography

[1] NICCS. Call for Proposals for the Next-generation Public-Key Cryptographic Algorithms, 2025. `https://www.niccs.org.cn/niccs/Notice/pc/content/content_1975896137741635584.html`.

[2] Zhen Qin and Siwei Sun. Extending the \(\mathtt{SPHINCS}^{+}\) framework: Varying the tree heights and chain lengths. Cryptology ePrint Archive, Paper 2025/2236, 2025. `https://eprint.iacr.org/2025/2236`.

[3] Andreas Hülsing, Mikhail A. Kudinov, Eyal Ronen, and Eylon Yogev. SPHINCS+C: compressing SPHINCS+ with (almost) no cost. In *44th IEEE Symposium on Security and Privacy, SP 2023, San Francisco, CA, USA, May 21-25, 2023*, pages 1435–1453. IEEE, 2023.

[4] Ray A. Perlner, John Kelsey, and David A. Cooper. Breaking category five \(\mathtt{SPHINCS}^{+}\) with SHA-256. In Jung Hee Cheon and Thomas Johansson, editors, *Post-Quantum Cryptography - 13th International Workshop, PQCrypto 2022, Virtual Event, September 28-30, 2022, Proceedings*, volume 13512 of *Lecture Notes in Computer Science*, pages 501–522. Springer, 2022.

[5] NIST. Stateless Hash-Based Digital Signature Standard. Federal Information Processing Standards Publication, FIPS 205, 2024. `https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf`.

[6] Kaiyi Zhang, Hongrui Cui, and Yu Yu. Revisiting the Constant-Sum Winternitz One-Time Signature with Applications to \(\mathtt{SPHINCS}^{+}\) and `XMSS`. In Helena Handschuh and Anna Lysyanskaya, editors, *Advances in Cryptology - CRYPTO 2023 - 43rd Annual International Cryptology Conference, CRYPTO 2023, Santa Barbara, CA, USA, August 20-24, 2023, Proceedings, Part V*, volume 14085 of *Lecture Notes in Computer Science*, pages 455–483. Springer, 2023.

[7] Mehdi Abri and Jonathan Katz. Shorter hash-based signatures using forced pruning. Cryptology ePrint Archive, Paper 2025/2069, 2025. `https://eprint.iacr.org/2025/2069`.

[8] David McGrew, Michael Curcio, and Scott Fluhrer. Leighton-Micali Hash-Based Signatures. RFC 8554, 2019. `https://datatracker.ietf.org/doc/html/rfc8554`.
