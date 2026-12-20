<!-- PDF page 1 -->

# \(\mathtt{FlexTree}\): A Stateless Hash-Based Signature Scheme

Siwei Sun<sup>1</sup>, `siweisun.isaac@gmail.com` \
Mehdi Abri<sup>2</sup>, `m8abri@gmail.com` \
Jonathan Katz<sup>3</sup>, `jkatz2@gmail.com` \
Zhen Qin<sup>1</sup>, `qinzhen23@mails.ucas.ac.cn`

<sup>1</sup>School of Cryptology, University of Chinese Academy of Sciences, China \
<sup>2</sup>University of Isfahan, Iran \
<sup>3</sup>Google, United States

June 29, 2026

<!-- PDF page 2 -->

<!-- blank page -->

<!-- PDF page 3 -->

## Contents

Chapter 1 Specification 11

1.1 Notations and Preliminaries 11

1.1.1 Arrays, Byte Strings, and Integers 12

1.1.2 Merkle Trees 12

1.1.3 Encoding Functions 13

1.2 FlexTree Parameters 20

1.3 Cryptographic Functions 21

1.4 The FlexTree Hypertree 21

1.5 Address Scheme 24

1.6 Member Functions 26

1.7 The One-time Signature (OTS) Scheme 27

1.7.1 OTS Public Key Generation 28

1.7.2 OTS Signature Generation 28

1.7.3 Computing an OTS Public Key From a Signature 30

1.8 eXtended Merkle Signature Scheme (XMSS) 31

1.8.1 Generating a Merkle Hash Tree 32

1.8.2 Generating an XMSS Signature 32

1.8.3 Computing an XMSS Public Key from a XMSS Signature 32

1.9 The FlexTree Hypertree Signature 35

1.9.1 Hypertree Signature Generation 35

1.9.2 Hypertree Signature Verification 35

1.10 The PORS+FP Few-time Signature 36

1.10.1 Generating PORS+FP Secret Values 36

1.10.2 Computing the Nodes of a PORS Tree 37

1.10.3 Generating a PORS+FP Signature 38

1.10.4 Computing a PORS+FP Public Key from a Signature 38

1.11 The FlexTree Signature Scheme 40

1.11.1 FlexTree Key Generation 42

1.11.2 FlexTree Signature Generation 42

1.11.3 Signature Verification 44

1.12 Parameter Sets and Instantiations 44

Chapter 2 Design Rationale 49

2.1 Notations and Preliminaries 49

2.2 The Inhomogeneous \(\mathtt{WOTS}^{\mathtt{C}}\) One-time Signature 50

2.3 The PORS+FP Few-time Signature Scheme 51

2.3.1 PORS: PRNG to Obtain a Random Subset 51

<!-- PDF page 4 -->

2.3.2 Limiting the Number of Authentication Nodes 51

2.4 The FlexTree Hypertree 52

Chapter 3 Security Analysis 55

3.1 Security Reduction 55

3.2 Concrete Security 56

Chapter 4 Performance Analysis 59

4.1 Theoretical Performance Analysis 59

4.2 Implementations and Benchmarks 61

4.3 Comparison with NIST Standard SLH-DSA 61

Chapter 5 Feature Overview 63

5.1 Techniques for Improving the SPHINCS\(^+\) Framework 63

5.2 Advantages and Limitations 64

Bibliography 64

<!-- PDF page 5 -->

## List of Figures

1.1 A PORS tree with 12 leaves 14

1.2 A PORS tree with 13 leaves 14

1.3 A PORS tree with 15 leaves 14

1.4 FlexTree hypertree 23

1.5 OTS hash address 24

1.6 OTS secret key generation address 24

1.7 OTS public key compression address 25

1.8 XMSS tree hash address 25

1.9 FTS tree hash address 25

1.10 FTS secret key generation address 26

1.11 Root hash address 26

1.12 Inhomogeneous \(\mathtt{WOTS}^{\mathtt{C}}\) signature data format 29

1.13 XMSS signature data format for the \(i\)-th layer 31

1.14 Hypertree signature data format 35

1.15 PORS+FP signature data format 37

1.16 FlexTree signature data format 43

2.1 The set of authentication nodes for \(\mathcal{I} = \{1, 6, 7, 8\}\) 52

2.2 The set of authentication nodes for \(\mathcal{I} = \{4, 5, 6, 7\}\) 52

<!-- PDF page 6 -->

<!-- blank page -->

<!-- PDF page 7 -->

## List of Tables

1.1 Member functions for addresses 27

1.2 Member functions for compressed addresses 27

1.3 FlexTree parameter sets 46

1.4 Definition of the functions for FlexTree-160 and FlexTree-256 47

1.5 Definition of the functions for FlexTree-384 and FlexTree-512 48

4.1 A theoretical analysis of the performance of the proposed signature algorithms 61

4.2 Benchmark results for the proposed signature algorithms 61

4.3 Performance comparison between SPHINCS\(^+\)-SHAKE-256\* and FlexTree-SHAKE-256\* 62

<!-- PDF page 8 -->

<!-- blank page -->

<!-- PDF page 9 -->

## List of Algorithms

1 \(\mathtt{toInt}(X, n)\) 12

2 \(\mathtt{toByte}(x, n)\) 13

3 \(\rho_1^{\binom{[t]}{k}} : \left[\binom{t}{k}\right] \to \binom{[t]}{k}\) 15

4 \(\rho_2^{\binom{[t]}{k}} : \left[\binom{t}{k}\right] \to \binom{[t]}{k}\) 16

5 \(\rho^{\binom{[t]}{k}} : \left[\binom{t}{k}\right] \to \binom{[t]}{k}\) 17

6 \(\mathtt{LowerBound}\) 19

7 \(\mathtt{chain}(\mathfrak{n}, i, s, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS})\) 28

8 \(\mathtt{pkGen}_{\mathtt{OTS}}(\mathbf{SK}.\mathtt{seed}, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS})\) 29

9 \(\mathtt{Sign}_{\mathtt{OTS}}(\mathfrak{n}, \mathbf{SK}.\mathtt{seed}, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS})\) 30

10 \(\mathtt{pkFromSig}_{\mathtt{OTS}}(\mathbf{SIG}_{\mathtt{OTS}}, M, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS})\) 31

11 \(\mathtt{xmssNode}(\mathbf{SK}.\mathtt{seed}, i, z, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS})\) 32

12 \(\mathtt{Sign}_{\mathtt{XMSS}}(M, \mathbf{SK}.\mathtt{seed}, \mathtt{idx}, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS})\) 33

13 \(\mathtt{pkFromSig}_{\mathtt{XMSS}}(\mathtt{idx}, \mathbf{SIG}_{\mathtt{XMSS}}, M, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS})\) 34

14 \(\mathtt{sign}_{\mathtt{HT}}(M, \mathbf{SK}.\mathtt{seed}, \mathbf{PK}.\mathtt{seed}, \mathtt{idxTree}, \mathtt{idxLeaf})\) 36

15 \(\mathtt{verify}_{\mathtt{HT}}(M, \mathbf{SIG}_{\mathtt{HT}}, \mathbf{PK}.\mathtt{seed}, \mathtt{idxTree}, \mathtt{idxLeaf}, \mathbf{PK}.\mathtt{root})\) 37

16 \(\mathtt{skGen}_{\mathtt{PORS}}(\mathbf{SK}.\mathtt{seed}, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS}, j)\) 38

17 \(\mathtt{node}_{\mathtt{PORS}}(\mathbf{SK}.\mathtt{seed}, i, z, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS})\) 39

18 \(\mathtt{octopus}(\mathcal{I})\) 39

19 \(\mathtt{sign}_{\mathtt{FTS}}(\mathsf{md}, \mathbf{SK}.\mathtt{seed}, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS}, \mathbf{R})\) 40

20 \(\mathtt{pkFromSig}_{\mathtt{PORS}}(\mathbf{SIG}_{\mathtt{PORS}}, \mathsf{md}, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS}, \mathbf{R})\) 40

21 \(\mathtt{computeRoot}(\sigma'_{\mathtt{PORS}}, \mathcal{I}, \mathrm{PK}.\mathrm{seed}, \mathrm{ADRS})\) 41

22 \(\mathtt{keyGen}_{\mathtt{SLH}}(\mathbf{SK}.\mathtt{seed}, \mathbf{SK}.\mathtt{prf}, \mathbf{PK}.\mathtt{seed})\) 42

23 \(\mathtt{signInternal}_{\mathtt{SLH}}(\mathsf{msg}, \mathbf{SK}, \mathtt{addrnd})\) 43

24 \(\mathtt{verifyInternal}_{\mathtt{SLH}}(\mathsf{msg}, \mathbf{SIG}, \mathbf{PK})\) 44

<!-- PDF page 10 -->

<!-- blank page -->

<!-- PDF page 11 -->

## Chapter 1

## Specification

This chapter specifies the stateless hash-based signature scheme `FlexTree`, and provides instances meeting the security requirement made by the *Call for Proposals for the Next-generation Public-Key Cryptographic Algorithms* from the Institute of Commercial Cryptography Standards of China (NICCS) [1]. The call for proposal requires that the submitted algorithms should provide parameter sets achieving the following security levels:

- Category I: 128-bit classical security and 80-bit quantum security.
- Category II: 256-bit classical security and 128-bit quantum security.
- Category III: 512-bit classical security and 256-bit quantum security.

Parameter sets with 384-bit classical security and 192-bit quantum security is optional. In this chapter, we provide parameter sets for all the security levels listed above, including the optional one. Note that for category I, our parameter set achieves 160-bit classical security and 80-bit quantum security.

### 1.1 Notations and Preliminaries

For a finite set \(\mathbb{G}\), the number of elements in \(\mathbb{G}\) is denoted by \(\lvert\mathbb{G}\rvert\). We use \(\mathbb{Z}_+\) to denote the set of all positive integers and let \(\mathbb{N} = \mathbb{Z}_+ \cup \{0\}\). The set of real numbers is denoted by \(\mathbb{R}\). Let \(\mathbb{F}_2 = \{0,1\}\) be the binary field and \(\mathbb{B} = \mathbb{F}_2^8\) be the set of all 8-bit strings (bytes). For a positive integer \(w\), \([w]\) is defined to be the set \(\{0,\cdots,w-1\}\). The Cartesian product of two sets \(A\) and \(B\) is represented by \(A \times B\). For \(\mathbf{w} = (w_0,\cdots,w_{l-1}) \in \mathbb{Z}_+^l\), the set \([w_0]\times\cdots\times[w_{l-1}]\) is abbreviated as \(\prod_{j=0}^{l-1}[w_j]\). When \(w_0 = \cdots = w_{l-1} = w\), \(\prod_{j=0}^{l-1}[w_j] = [w]^l\). For \(i \in \mathbb{N}\) and \(m \in \mathbb{Z}_+\), \(\mathtt{toBin}(i,m)\) is the \(m\)-bit binary representation of \(i\). For example, \(\mathtt{toBin}(5,8) =\) `00000101`. Let \(x\) be a binary string, \(\mathtt{Int}(x)\) denotes the unsigned integer it represents, \(\mathtt{leadingBits}(x,n)\) denotes the most significant \(n\) bits and \(\mathtt{trailingBits}(x,n)\) denotes the least significant \(n\) bits of \(x\).

To simplify the presentation, we introduce the helper function \(\mathtt{IntSeq}_{\mathbf{w}}(\cdot)\), which converts a binary string or an integer to a sequence of integers. Let \(\mathbf{w} = (w_0,\cdots,w_{v-1}) \in \mathbb{Z}_+^v\) and \(s\) be a \((\log_2 w_0 + \cdots + \log_2 w_{v-1})\)-bit binary string. Then, \(\mathtt{IntSeq}_{\mathbf{w}}(s) = (i_0,\cdots,i_{v-1})\), where \(i_t\) for \(0 \le t < v\) is the non-negative integer represented by the \(\log_2 w_t\)-bit substring formed by the \(((\sum_{j=0}^{t}\log_2 w_j) - \log_2 w_t)\)-th bit to \(((\sum_{j=0}^{t}\log_2 w_j) - 1)\)-th bit segment of \(s\). When the input is a non-negative integer \(k \in \{0,\cdots,2^{\log_2 w_0+\cdots+\log_2 w_{v-1}} - 1\}\), \(\mathtt{IntSeq}_{\mathbf{w}}(k)\) should be understood as \(\mathtt{IntSeq}_{\mathbf{w}}(\mathtt{toBin}(k,\log_2 w_0+\cdots+\log_2 w_{v-1}))\).

<!-- PDF page 12 -->

**Example 1.** Let \(s =\) `101011` be a 6-bit binary string, \(k = 27\) be an integer whose binary representation is `11011`, and \(\mathbf{w} = (4,8,2)\). Then, \(\mathtt{IntSeq}_{\mathbf{w}}(s) = (2,5,1)\), and \(\mathtt{IntSeq}_{\mathbf{w}}(k) = \mathtt{IntSeq}_{\mathbf{w}}(\mathtt{toBin}(k,6)) = \mathtt{IntSeq}_{\mathbf{w}}(\)`011011`\() = (1,5,1)\).

For \(a \in \mathbb{N}\) and \(b \in \mathbb{Z}_+\), \(a \bmod b\) denotes the integer \(i\) in \(\{0,\cdots,b-1\}\) such that \(a - i\) is divisible by \(b\). In addition, \(a\) quo \(b\) denotes the integer \(j = \frac{a-i}{b}\).

Let \(l\), \(w_0\), \(\cdots\), \(w_{l-1}\) be positive integers. For \(s \in [1 + \sum_{j=0}^{l-1}(w_j - 1)]\), we define \(\mathcal{C}_s(\prod_{j=0}^{l-1}[w_j])\) to be the set \(\left\{(v_0,\cdots,v_{l-1}) \in \prod_{j=0}^{l-1}[w_j] : \sum_{j=0}^{l-1} v_j = s\right\}\).

For positive integers \(t\) and \(k\) with \(k \le t\), we define \(\binom{[t]}{k}\) to be the set

\[
\{(y_0,\cdots,y_{k-1}) : y_0 < \cdots < y_{k-1}, y_j \in [t], j \in [k]\}. \tag{1.1}
\]

We regard \(\binom{[t]}{k}\) to be the set of all \(k\)-element subsets of \([t]\) when necessary.

#### 1.1.1 Arrays, Byte Strings, and Integers

If \(X\) is a byte string of length \(n\), then \(X[i]\) for \(i \in \{0,\cdots,n-1\}\) will refer to the \(i\)-th element in the string \(X\). If \(X\) is an array of \(m\) \(n\)-byte strings, then \(X[i]\) for \(i \in \{0,\cdots,m-1\}\) will refer to the \(i\)-th \(n\)-byte string in \(X\), and \(X\) will refer to the \(m \cdot n\)-byte string \(X[0] \parallel X[1] \parallel \cdots \parallel X[m-1]\). A byte string may be interpreted as the big-endian representation of an integer. In such cases, a byte string \(X\) of length \(n\) is converted to the integer

\[
X[0] \cdot 256^{n-1} + X[1] \cdot 256^{n-2} + \cdots + X[n-2] \cdot 256 + X[n-1]. \tag{1.2}
\]

Similarly, an integer \(x\) may be converted to a byte string of length \(n\) by finding coefficients \(x_0, x_1, \cdots, x_{n-1} \in \{0,\cdots,255\}\) such that

\[
x = x_0 \cdot 256^{n-1} + x_1 \cdot 256^{n-2} + \cdots + x_{n-2} \cdot 256 + x_{n-1} \tag{1.3}
\]

and then setting the byte string to be \(x_0 \parallel \cdots \parallel x_{n-1}\). Algorithm 1 is a function that converts a byte string \(X\) of length \(n\) to an integer, and Algorithm 2 is a function that converts an integer \(x\) to a byte string of length \(n\).

**Algorithm 1:** \(\mathtt{toInt}(X,n)\)

**Input:** An \(n\)-byte string \(X\) \
**Output:** Integer value of \(X\) \
1: \(total \leftarrow 0\) \
2: **for** \(i\) from 0 to \(n-1\) **do** \
3: &emsp;\(total \leftarrow 256 \cdot total + X[i]\) \
4: **return** \(total\)

#### 1.1.2 Merkle Trees

Our design extensively employs a special type of binary tree called Merkle trees. We assume the reader is familiar with binary trees and just fix some notations here.

<!-- PDF page 13 -->

**Algorithm 2:** \(\mathtt{toByte}(x,n)\)

**Input:** In integers \(x\) and \(n\) \
**Output:** An array of \(n\) bytes containing binary representation of \(x\) in big-endian byte-order \
1: \(total \leftarrow x\) \
2: **for** \(i\) from 0 to \(n-1\) **do** \
3: &emsp;\(S[n-1-i] \leftarrow total \bmod 256\) \
4: &emsp;\(total \leftarrow (total \gg 8)\) \
5: **return** \(S\)

**Definition 1.** A full binary tree is a binary tree with either 0 or 2 child nodes for each node. A complete binary tree is a binary tree where all levels are completely filled except the lowest, which is filled from left to right.

A Merkle tree is a type of full and complete binary tree whose interior nodes (non-leaf nodes) can be computed from their child nodes with some hash functions. In our design, the public key of a `PORS+FP` few-time signature scheme corresponds to the root of a Merkle tree with \(t\) leaves, called a `PORS` tree (see Section 1.10). For example, Figure 1.1, Figure 1.2, and Figure 1.3 present three `PORS` trees with 12 leaves, 13 leaves and 15 leaves, respectively. For a `PORS` tree with \(t\) leaves, the height of the tree is \(h_{\mathtt{PORS}} = \lceil \log_2 t \rceil\). Let \(s = t - 2^{h_{\mathtt{PORS}}-1}\). There are \(2s\) leaves with height 0 and \(t - 2s\) leaves with height 1. Moreover, for \(j \ge 2s\), the \(j\)-th leaf of the `PORS` tree is the \((j-s)\)-th leaf in the 1st level (the sequence of nodes with height 1) of the tree. Taking Figure 1.2 for example, the 10th leaf of the `PORS` tree is the \(5 = (10-5)\)-th node in the 1st level. In our design, we also employ `XMSS` trees (see Section 1.8), which are perfect binary trees. A perfect binary tree is a type of full and complete binary tree with \(2^{h'}\) nodes, where all interior nodes have exactly two children and all leaf nodes are at the same depth.

**Lemma 1.** The parent node of the \(j\)-th node in level \(i\) of a Merkle tree is the \(\mathsf{par}(j)\)-th node in level \(i+1\), where \(\mathsf{par}(j) = j \gg 1\).

**Lemma 2.** The \(i\)-th node and \(j\)-th node in a same level of a Merkle tree are siblings if and only if \(i \oplus j = 1\). Therefore, let \(\mathsf{sib}(i) = i \oplus 1\). Then, \(i\)-th node and \(\mathsf{sib}(i)\)-th node in a same level are siblings.

**Lemma 3.** The \(j\)-th node in level \(i\) (\(i < h\)) of a Merkle tree with height \(h\) is a left node if and only if \(j \wedge 1 = 0\).

**Lemma 4.** Given \(t\) leaf nodes \(\mathfrak{n}_0^{(0)}, \cdots, \mathfrak{n}_{t-1}^{(0)}\) it takes \(t-1\) hash evaluations to compute the root node of the Merkle tree whose leaf nodes are \(\mathfrak{n}_0^{(0)}, \cdots, \mathfrak{n}_{t-1}^{(0)}\).

*Proof.* The number of hash evaluations is the number of all interior (non-leaf) nodes, which is \(s + 2^{h_{\mathtt{PORS}}-2+1} - 1 = t - 2^{h_{\mathtt{PORS}}-1} + 2^{h_{\mathtt{PORS}}-1} - 1 = t - 1\). \(\square\)

#### 1.1.3 Encoding Functions

The `PORS+FP` few-time signatures in `FlexTree` (Section 1.10) uses a bijective encoding functions given by Algorithm 3.

<!-- PDF page 14 -->

**Figure 1.1:** A `PORS` tree with 12 leaves

> **[Figure description]** Binary tree drawn top-down with five rows of circular nodes, each node labelled with its index within its row (row 0 is the root at the top, row 4 the bottom). Row 0: node 0. Row 1: nodes 0, 1. Row 2: nodes 0, 1, 2, 3. Row 3: nodes 0, 1, 2, 3, 4, 5, 6, 7. Row 4: nodes 0, 1, 2, 3, 4, 5, 6, 7. Edges: root 0 to row-1 nodes 0 and 1; row-1 node 0 to row-2 nodes 0 and 1; row-1 node 1 to row-2 nodes 2 and 3; row-2 node 0 to row-3 nodes 0 and 1; row-2 node 1 to row-3 nodes 2 and 3; row-2 node 2 to row-3 nodes 4 and 5; row-2 node 3 to row-3 nodes 6 and 7; row-3 node 0 to row-4 nodes 0 and 1; row-3 node 1 to row-4 nodes 2 and 3; row-3 node 2 to row-4 nodes 4 and 5; row-3 node 3 to row-4 nodes 6 and 7. Row-3 nodes 4, 5, 6, 7 have no children.

**Figure 1.2:** A `PORS` tree with 13 leaves

> **[Figure description]** Binary tree drawn top-down with five rows of circular nodes, each node labelled with its index within its row (row 0 is the root at the top, row 4 the bottom). Row 0: node 0. Row 1: nodes 0, 1. Row 2: nodes 0, 1, 2, 3. Row 3: nodes 0, 1, 2, 3, 4, 5, 6, 7. Row 4: nodes 0, 1, 2, 3, 4, 5, 6, 7, 8, 9. Edges: root 0 to row-1 nodes 0 and 1; row-1 node 0 to row-2 nodes 0 and 1; row-1 node 1 to row-2 nodes 2 and 3; row-2 node 0 to row-3 nodes 0 and 1; row-2 node 1 to row-3 nodes 2 and 3; row-2 node 2 to row-3 nodes 4 and 5; row-2 node 3 to row-3 nodes 6 and 7; row-3 node 0 to row-4 nodes 0 and 1; row-3 node 1 to row-4 nodes 2 and 3; row-3 node 2 to row-4 nodes 4 and 5; row-3 node 3 to row-4 nodes 6 and 7; row-3 node 4 to row-4 nodes 8 and 9. Row-3 nodes 5, 6, 7 have no children.

**Figure 1.3:** A `PORS` tree with 15 leaves

> **[Figure description]** Binary tree drawn top-down with five rows of circular nodes, each node labelled with its index within its row (row 0 is the root at the top, row 4 the bottom). Row 0: node 0. Row 1: nodes 0, 1. Row 2: nodes 0, 1, 2, 3. Row 3: nodes 0, 1, 2, 3, 4, 5, 6, 7. Row 4: nodes 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13. Edges: root 0 to row-1 nodes 0 and 1; row-1 node 0 to row-2 nodes 0 and 1; row-1 node 1 to row-2 nodes 2 and 3; row-2 node 0 to row-3 nodes 0 and 1; row-2 node 1 to row-3 nodes 2 and 3; row-2 node 2 to row-3 nodes 4 and 5; row-2 node 3 to row-3 nodes 6 and 7; row-3 node 0 to row-4 nodes 0 and 1; row-3 node 1 to row-4 nodes 2 and 3; row-3 node 2 to row-4 nodes 4 and 5; row-3 node 3 to row-4 nodes 6 and 7; row-3 node 4 to row-4 nodes 8 and 9; row-3 node 5 to row-4 nodes 10 and 11; row-3 node 6 to row-4 nodes 12 and 13. Row-3 node 7 has no children.

<!-- PDF page 15 -->

**Lemma 5.** Let \([t] = \{0,\cdots,t-1\}\). Then, the map

\[
\rho_1^{\binom{[t]}{k}} : \left[\binom{t}{k}\right] \to \binom{[t]}{k},
\]

implemented by Algorithm 3 is a bijection.

**Lemma 6.** For \(t > k\), we have the following identity

\[
\binom{t}{k} = \binom{t-1}{k-1} + \binom{t-2}{k-1} + \cdots + \binom{k-1}{k-1}. \tag{1.4}
\]

For the integer \(v \in [\binom{t}{k}]\), Algorithm 3 computes the \(k\)-element vector \(\rho_1^{\binom{[t]}{k}}(v)\) entry by entry. If \(x\) is the value of \(y_{i-1}\), then the remaining \(k-i\) entries \((y_i,\cdots,y_{k-1})\) must be chosen from \(\{x+1,\cdots,t-1\}\). Thus, there are \(\binom{t-x-1}{k-i}\) possible completions.

**Algorithm 3:** \(\rho_1^{\binom{[t]}{k}} : [\binom{t}{k}] \to \binom{[t]}{k}\)

**Input:** An integer \(v \in [\binom{t}{k}]\) \
**Output:** An increasing sequence \(y = (y_0,\cdots,y_{k-1})\) such that each \(y_i \in [t]\) \
1: \(r \leftarrow v\) \
2: \(p \leftarrow 0\) \
3: **for** \(i\) from 1 to \(k\) **do** \
4: &emsp;**for** \(x\) from \(p\) to \(t-k+i-1\) **do** \
5: &emsp;&emsp;\(c \leftarrow \binom{t-x-1}{k-i}\) \
6: &emsp;&emsp;**if** \(r \ge c\) **then** \
7: &emsp;&emsp;&emsp;\(r \leftarrow r-c\) \
8: &emsp;&emsp;**else** \
9: &emsp;&emsp;&emsp;\(y_{i-1} \leftarrow x\) \
10: &emsp;&emsp;&emsp;\(p \leftarrow x+1\) \
11: &emsp;&emsp;&emsp;**break** \
12: **return** \((y_0,\cdots,y_{k-1})\)

For efficiency considerations in the actual implementation, our code adopts a logic similar to that of Algorithm 5, instead of directly implementing Algorithm 3. We introduce Algorithm 4 to prove that Algorithm 5 is equivalent to Algorithm 3.

It is clear that, Algorithm 4 is equivalent to Algorithm 3. Consider the \(i\)-th iteration. The candidate value \(x\) in Algorithm 4 ranges over \(x \in \{p,\ldots,t-k+i-1\}\). Instead of describing the selection process by the final position \(x\), we describe it by the number of skipped blocks. Let \(M = t-p-k+i\), for \(0 \le j \le M-1\), we define \(B_j\) recursively by \(B_0 = 0\) and \(B_{j+1} = B_j + \binom{t-p-j-1}{k-i}\), therefore \(B_j = \sum_{\ell=0}^{j-1} \binom{t-p-\ell-1}{k-i}\). Here \(B_j\) denotes the total size of the blocks skipped before the \(j\)-th candidate is selected. The value \(B_0 = 0\) is simply the initial value of this recurrence, corresponding to the situation where no block has yet been skipped.

The core of Algorithm 4 is to find the smallest \(z \in \{p,\cdots,t-k+i-1\}\) such that

\[
\binom{t-p-1}{k-i} + \binom{t-p-2}{k-i} + \cdots + \binom{t-z}{k-i} + \binom{t-z-1}{k-i} > r. \tag{1.5}
\]

<!-- PDF page 16 -->

**Algorithm 4:** \(\rho_2^{\binom{[t]}{k}} : [\binom{t}{k}] \to \binom{[t]}{k}\)

**Input:** An integer \(v \in [\binom{t}{k}]\) \
**Output:** An increasing sequence \(y = (y_0,\cdots,y_{k-1})\) such that each \(y_i \in [t]\) \
1: \(r \leftarrow v\) \
2: \(p \leftarrow 0\) \
3: **for** \(i\) from 1 to \(k\) **do** \
4: &emsp;\(x \leftarrow \min\left\{z \in \{p,\cdots,t-k+i-1\} : \sum_{u=p}^{z} \binom{t-u-1}{k-i} > r\right\}\) \
5: &emsp;**if** \(x = p\) **then** \
6: &emsp;&emsp;\(r \leftarrow r\) \
7: &emsp;**else** \
8: &emsp;&emsp;\(r \leftarrow r - \sum_{u=p}^{x-1} \binom{t-u-1}{k-i}\) \
9: &emsp;\(y_{i-1} \leftarrow x\) \
10: &emsp;\(p \leftarrow x+1\) \
11: **return** \((y_0,\cdots,y_{k-1})\)

Equivalently, it skips as many complete blocks as possible while the total skipped size does not exceed \(r\). Hence, if \(x = p + j^*\), then \(j^* = \max\{j \in \{0,\ldots,M-1\} : B_j \le r\}\).

By identity \(\binom{N}{r} - \binom{N-1}{r} = \binom{N-1}{r-1}\), taking \(N = t-p-j\) and \(r = k-i+1\) gives \(\binom{t-p-j-1}{k-i} = \binom{t-p-j}{k-i+1} - \binom{t-p-j-1}{k-i+1}\), substituting this into the expression of \(B_j\), we obtain

\[
\begin{aligned}
B_j &= \sum_{\ell=0}^{j-1} \left( \binom{t-p-\ell}{k-i+1} - \binom{t-p-\ell-1}{k-i+1} \right) \\
&= \left( \binom{t-p}{k-i+1} - \binom{t-p-1}{k-i+1} \right) + \left( \binom{t-p-1}{k-i+1} - \binom{t-p-2}{k-i+1} \right) \\
&\quad + \cdots + \left( \binom{t-p-j+1}{k-i+1} - \binom{t-p-j}{k-i+1} \right) .
\end{aligned}
\]

All intermediate terms cancel out, and hence \(B_j = \binom{t-p}{k-i+1} - \binom{t-p-j}{k-i+1}\). For \(j = 0\), the same closed form also holds, since \(\binom{t-p}{k-i+1} - \binom{t-p}{k-i+1} = 0 = B_0\). Therefore, for all \(0 \le j \le M\), we have \(B_j = \binom{t-p}{k-i+1} - \binom{t-p-j}{k-i+1}\).

Let \(\mathsf{base} = \binom{t-p}{k-i+1}\) and \(\mathsf{target} = \mathsf{base} - r\). Then the condition \(B_j \le r\) is equivalent to \(\binom{t-p}{k-i+1} - \binom{t-p-j}{k-i+1} \le r\), and hence to \(\binom{t-p-j}{k-i+1} \ge \mathsf{target}\). We set \(n = t-p-j\), as \(j\) ranges over \(\{0,\ldots,M-1\}\), the corresponding \(n\) ranges over \(\{k-i+1,\ldots,t-p\}\). Moreover, maximizing \(j\) is equivalent to minimizing \(n\). Consequently, \(n^* = t-p-j^* = \min\{n \in \{k-i+1,\ldots,t-p\} : \binom{n}{k-i+1} \ge \mathsf{target}\}\). This is exactly the value returned by \(\mathsf{LowerBound}(k-i+1, t-p, k-i+1, \mathsf{target})\). Finally, since \(n^* = t-p-j^*\), we obtain \(x = p + j^* = p + (t-p-n^*) = t-n^*\). Thus the assignment \(x \leftarrow t-n\) in Algorithm 5 follows directly from the selection rule of Algorithm 4. When \(k-i+1 = 1\), the same derivation gives \(n^* = \min\{n \in \{1,\ldots,t-p\} : n \ge \mathsf{target}\} = \mathsf{target}\), which explains the special branch \(n \leftarrow \mathsf{target}\) in Algorithm 5. Thus, we have Algorithm 4 is equivalent to Algorithm 5.

For the Algorithm 6, in each call to the lower-bound subroutine, we have \(\mathsf{low} = \mathsf{choose}\) and \(\mathsf{high} = t-p\), where \(\mathsf{choose}\) is the number of elements that still need to be selected

<!-- PDF page 17 -->

**Algorithm 5:** \(\rho^{\binom{[t]}{k}} : [\binom{t}{k}] \to \binom{[t]}{k}\)

**Input:** An integer \(v \in [\binom{t}{k}]\) \
**Output:** An increasing sequence \(y = (y_0,\cdots,y_{k-1})\) such that each \(y_i \in [t]\) \
1: \(r \leftarrow v\) \
2: \(p \leftarrow 0\) \
3: **for** \(i\) from 1 to \(k\) **do** \
4: &emsp;\(\mathsf{choose} \leftarrow k-i+1\) \
5: &emsp;\(\mathsf{low} \leftarrow \mathsf{choose}\) \
6: &emsp;\(\mathsf{high} \leftarrow t-p\) \
7: &emsp;\(\mathsf{base} \leftarrow \mathsf{GetPrecompBinom}(t-p, \mathsf{choose})\) \
8: &emsp;\(\mathsf{target} \leftarrow \mathsf{base} - r\) \
9: &emsp;**if** \(\mathsf{choose} = 1\) **then** \
10: &emsp;&emsp;\(n \leftarrow \mathsf{target}\) \
11: &emsp;&emsp;\(c_n \leftarrow n\) \
12: &emsp;**else** \
13: &emsp;&emsp;\(n, c_n \leftarrow \mathtt{LowerBound}(\mathsf{low}, \mathsf{high}, \mathsf{choose}, \mathsf{target})\) \
14: &emsp;\(x \leftarrow t-n\) \
15: &emsp;\(r \leftarrow c_n - \mathsf{target}\) \
16: &emsp;\(y_{i-1} \leftarrow x\) \
17: &emsp;\(p \leftarrow x+1\) \
18: **return** \((y_0,\cdots,y_{k-1})\)

and \(p\) is the smallest admissible value for the current element. Thus, it suffices to show that \(t-p \ge \mathsf{choose}\). Initially, \(p = 0\) and \(\mathsf{choose} = k\), so the claim holds. Suppose that \(t-p \ge \mathsf{choose}\) holds at the beginning of an iteration. The algorithm selects an element \(x\) satisfying \(x = t-n \le t-\mathsf{choose}\) and then sets \(p' = x+1\) and \(\mathsf{choose}' = \mathsf{choose}-1\). From \(x \le t-\mathsf{choose}\), we get \(t-p' = t-x-1 \ge \mathsf{choose}-1 = \mathsf{choose}'\). Hence the invariant is preserved. By induction, every call satisfies \(\mathsf{high} = t-p \ge \mathsf{choose} = \mathsf{low}\), so that \(n \ge \mathsf{choose}\) in Algorithm 6.

Some binomial coefficients used by the Algorithm 5 and 6 are precomputed before execution. The function \(\mathsf{GetPrecompBinom}(n,r)\) is used to obtain the value \(\binom{n}{r}\). The parameter stride is a macro-defined constant that is fixed before the algorithm runs, which denotes the spacing between precomputed binomial coefficients. When \(\mathrm{stride} = 1\), the table contains every required value, so \(\mathsf{GetPrecompBinom}(n,r)\) can directly return \(\binom{n}{r}\). When \(\mathrm{stride} > 1\), the Algorithm 6 first searches only over block boundary positions, namely multiples of stride. It computes \(\mathrm{firstBlock} = \lceil \mathrm{low}/\mathrm{stride} \rceil\) and \(\mathrm{lastBlock} = \lfloor \mathrm{high}/\mathrm{stride} \rfloor\), which are the first and last block indices whose boundary points lie in the interval \([\mathrm{low}, \mathrm{high}]\). If such block boundaries exist, the algorithm performs a binary search on the block indices. For a middle block midBlock, it sets \(m = \mathrm{midBlock} \cdot \mathrm{stride}\) and compares \(c_m = \binom{m}{\mathrm{choose}}\) with the target \(T\). If \(c_m \ge T\), the desired point may be at this boundary or before it, so the search moves left; otherwise, the desired point must be after it, so the search moves right. If the desired point lies before the first block boundary, the binary search returns blockLow = firstBlock, and the later clipping step \(\mathrm{start} \leftarrow \max(\mathrm{start}, \mathrm{low})\) makes the final scan begin at low. If the desired point lies after the last block boundary, then no block boundary satisfies the condition, and the algorithm sets start to the position immediately after the last block

<!-- PDF page 18 -->

boundary and end to high. If there is no block boundary inside \([\mathrm{low}, \mathrm{high}]\), the algorithm simply scans the whole interval by setting \(\mathrm{start} = \mathrm{low}\) and \(\mathrm{end} = \mathrm{high}\). Finally, it computes \(c = \binom{\mathrm{start}}{\mathrm{choose}}\) and scans forward until \(c \ge T\), updating the binomial coefficient by the recurrence \(c \leftarrow c \cdot (\mathrm{start}+1)/(\mathrm{start}+1-\mathrm{choose})\). Thus, this branch first performs a coarse search on block boundaries and then performs a fine scan inside the remaining small interval. A smaller stride gives more precomputed values and therefore less local scanning, but it requires more memory. A larger stride reduces memory usage, but it increases the maximum number of recurrence steps needed inside each block. Thus, stride controls the trade-off between storage cost and search time.

Line 43 of Algorithm 6 uses an exact-division optimization. Since the dividend is known to be divisible by the divisor, the power-of-two part is handled by right shifts, while the remaining odd part is divided by multiplying with its inverse modulo \(2^{64}\). This avoids expensive hardware division instructions and makes the division faster in practice.

<!-- PDF page 19 -->

**Algorithm 6:** `LowerBound`

**Input:** Integers \(\mathsf{low}\), \(\mathsf{high}\), \(\mathsf{choose}\), and a target value \(T\) \
**Output:** The smallest integer \(n \in [\mathsf{low}, \mathsf{high}]\) such that \(\binom{n}{\mathsf{choose}} \ge T\), together with \(c_n = \binom{n}{\mathsf{choose}}\) \
1: Notation \
2: **if** \(\mathrm{stride} = 1\) **then** \
3: &emsp;**while** \(\mathsf{low} < \mathsf{high}\) **do** \
4: &emsp;&emsp;\(m \leftarrow \mathsf{low} + \lfloor (\mathsf{high}-\mathsf{low})/2 \rfloor\) \
5: &emsp;&emsp;\(c_m \leftarrow \mathsf{GetPrecompBinom}(m, \mathsf{choose})\) \
6: &emsp;&emsp;**if** \(c_m \ge T\) **then** \
7: &emsp;&emsp;&emsp;\(\mathsf{high} \leftarrow m\) \
8: &emsp;&emsp;**else** \
9: &emsp;&emsp;&emsp;\(\mathsf{low} \leftarrow m+1\) \
10: &emsp;\(c_n \leftarrow \mathsf{GetPrecompBinom}(\mathsf{low}, \mathsf{choose})\) \
11: &emsp;**return** \((\mathsf{low}, c_n)\) \
12: **else** \
13: &emsp;\(\mathrm{firstBlock} \leftarrow \lceil \mathsf{low}/\mathrm{stride} \rceil\) \
14: &emsp;\(\mathrm{lastBlock} \leftarrow \lfloor \mathsf{high}/\mathrm{stride} \rfloor\) \
15: &emsp;**if** \(\mathrm{firstBlock} \le \mathrm{lastBlock}\) **then** \
16: &emsp;&emsp;\(\mathrm{blockLow} \leftarrow \mathrm{firstBlock}\) \
17: &emsp;&emsp;\(\mathrm{blockHigh} \leftarrow \mathrm{lastBlock}+1\) \
18: &emsp;&emsp;**while** \(\mathrm{blockLow} < \mathrm{blockHigh}\) **do** \
19: &emsp;&emsp;&emsp;\(\mathrm{midBlock} \leftarrow \mathrm{blockLow} + \lfloor (\mathrm{blockHigh}-\mathrm{blockLow})/2 \rfloor\) \
20: &emsp;&emsp;&emsp;\(m \leftarrow \mathrm{midBlock} \cdot \mathrm{stride}\) \
21: &emsp;&emsp;&emsp;\(c_m \leftarrow \mathsf{GetPrecompBinom}(m, \mathsf{choose})\) \
22: &emsp;&emsp;&emsp;**if** \(c_m \ge T\) **then** \
23: &emsp;&emsp;&emsp;&emsp;\(\mathrm{blockHigh} \leftarrow \mathrm{midBlock}\) \
24: &emsp;&emsp;&emsp;**else** \
25: &emsp;&emsp;&emsp;&emsp;\(\mathrm{blockLow} \leftarrow \mathrm{midBlock}+1\) \
26: &emsp;&emsp;**if** \(\mathrm{blockLow} \le \mathrm{lastBlock}\) **then** \
27: &emsp;&emsp;&emsp;\(\mathrm{end} \leftarrow \mathrm{blockLow} \cdot \mathrm{stride}\) \
28: &emsp;&emsp;&emsp;**if** \(\mathrm{blockLow} = 0\) **then** \
29: &emsp;&emsp;&emsp;&emsp;\(\mathrm{start} \leftarrow \mathsf{low}\) \
30: &emsp;&emsp;&emsp;**else** \
31: &emsp;&emsp;&emsp;&emsp;\(\mathrm{start} \leftarrow (\mathrm{blockLow}-1) \cdot \mathrm{stride}+1\) \
32: &emsp;&emsp;**else** \
33: &emsp;&emsp;&emsp;\(\mathrm{lastBase} \leftarrow \mathrm{lastBlock} \cdot \mathrm{stride}\) \
34: &emsp;&emsp;&emsp;\(\mathrm{start} \leftarrow \mathrm{lastBase}+1\) \
35: &emsp;&emsp;&emsp;\(\mathrm{end} \leftarrow \mathsf{high}\) \
36: &emsp;&emsp;\(\mathrm{start} \leftarrow \max(\mathrm{start}, \mathsf{low})\) \
37: &emsp;&emsp;\(\mathrm{end} \leftarrow \min(\mathrm{end}, \mathsf{high})\) \
38: &emsp;**else** \
39: &emsp;&emsp;\(\mathrm{start} \leftarrow \mathsf{low}\) \
40: &emsp;&emsp;\(\mathrm{end} \leftarrow \mathsf{high}\) \
41: &emsp;\(c \leftarrow \mathsf{GetPrecompBinom}(\mathrm{start}, \mathsf{choose})\) \
42: &emsp;**while** \(\mathrm{start} < \mathrm{end}\) *and* \(c < T\) **do** \
43: &emsp;&emsp;\(c \leftarrow c \cdot (\mathrm{start}+1)/(\mathrm{start}+1-\mathsf{choose})\) \
44: &emsp;&emsp;\(\mathrm{start} \leftarrow \mathrm{start}+1\) \
45: &emsp;**return** \((\mathrm{start}, c)\)

<!-- PDF page 20 -->

### 1.2 `FlexTree` Parameters

In our design, the following parameters are used.

- \(n\): The security strength of the signature is \(8n\)-bit with respect to classical attacks. The size of a node of an `XMSS` tree is \(n\)-byte. The node of a hash chain is \(n\)-byte. The size of a node of a `PORS` tree is \(n\)-byte.
- `len`: The inhomogeneous \(\mathtt{WOTS}^{\mathtt{C}}\) hash-chain based one-time signature scheme contains `len` chains.
- \(\mathbf{w} = (w_0,\cdots,w_{\mathtt{len}-1})\): The generalized Winternitz parameter. For \(0 \le i <\) `len`, the \(i\)-th chain of the one-time signature has \(w_i\) nodes, indexed by \(\{0,\cdots,w_i-1\}\).
- \(z_b\): When we sign the root node of an `XMSS` tree or a `PORS` tree with the inhomogeneous \(\mathtt{WOTS}^{\mathtt{C}}\) OTS, we need to repeatedly hash the node with a hash function until the highest \(z_b\)-bit segment of the output is \(0^{z_b}\).
- \(n_{\mathtt{ctr}}^{\mathtt{OTS}}\): The size of the counter stored in the signature of an OTS in bytes. Currently, we set \(n_{\mathtt{ctr}}^{\mathtt{OTS}} = 4\).
- \(t\)： A `PORS` tree has \(t\) leaf nodes.
- \(k\): A `PORS+FP` signature contains the authentication information for \(k\) leaf nodes of the underlying `PORS` tree.
- \(m_{\mathtt{MAX}}\): A `PORS+FP` signature contains at most \(m_{\mathtt{MAX}}\) authentication nodes, excluding the \(k\) leaves of the `PORS` tree to be authenticated.
- \(n_{\mathtt{ctr}}^{\mathtt{FTS}}\): The `PORS+FP` signature contains a \(n_{\mathtt{ctr}}^{\mathtt{FTS}}\)-byte counter. Currently we set \(n_{\mathtt{ctr}}^{\mathtt{FTS}} = 4\).
- \(d\): There are \(d\) layers of `XMSS` trees in the virtual hypertree.
- \(h\): The total height of the `FlexTree` virtual hypertree is \(h\).

When the above parameters are given, we can determine the values of the following parameters.

- \(\mathbf{h} = (h_0,\cdots,h_{d-1})\): The height of the `XMSS` trees in layer \(i\) of the virtual hypertree is \(h_i\), where \(h_0 = \cdots = h_{k-1} = \lceil \frac{h}{d} \rceil\), \(h_k = \cdots = h_{d-1} = \lfloor \frac{h}{d} \rfloor\), and \(h_0 + \cdots + h_{d-1} = h\).
- \(m\): To sign a message \(\mathsf{msg}\), we first hash it to an \(m\)-byte digest with

  \[
  m = \left\lceil \frac{h - h_0}{8} \right\rceil + \left\lceil \frac{h_0}{8} \right\rceil + n.
  \]

- \(h_{\mathtt{PORS}}\): The height of the `PORS` tree is \(h_{\mathtt{PORS}} = \lceil \log_2 t \rceil\).
- \(s\): Let \(s = t - 2^{h_{\mathtt{PORS}}-1}\). Then, there are \(2s\) leaves with height 0 and \(2^{h_{\mathtt{PORS}}-1} - s\) leaves with height 1 in the `PORS` tree.

<!-- PDF page 21 -->

## 1.3 Cryptographic Functions

We employ the following functions in our design:

\[
\begin{cases}
\mathbf{F} : \mathbb{B}^n \times \mathbb{B}^{32} \times \mathbb{B}^n \to \mathbb{B}^n \\
\mathbf{H} : \mathbb{B}^n \times \mathbb{B}^{32} \times \mathbb{B}^{2n} \to \mathbb{B}^n \\
\mathbf{H}_{\mathtt{PORS}} : \mathbb{B}^n \times \mathbb{B}^n \times \mathbb{B}^{n^{\mathtt{FTS}}_{\mathtt{ctr}}} \to \mathbb{B}^{n+\left\lceil \frac{\log_2 \binom{t}{k}}{8} \right\rceil} \\
\mathbf{H}_{\mathtt{Root}} : \mathbb{B}^n \times \mathbb{B}^{32} \times \mathbb{B}^n \to \mathbb{B}^n \\
\mathbf{T}_{\mathtt{len}} : \mathbb{B}^n \times \mathbb{B}^{32} \times \mathbb{B}^{\mathtt{len} \cdot n} \to \mathbb{B}^n \\
\mathbf{PRF}_{\mathtt{MSG}} : \mathbb{B}^n \times \mathbb{B}^n \times \mathbb{B}^* \to \mathbb{B}^n \\
\mathbf{H}_{\mathtt{MSG}} : \mathbb{B}^n \times \mathbb{B}^n \times \mathbb{B}^n \times \mathbb{B}^* \to \mathbb{B}^m \\
\mathbf{PRF} : \mathbb{B}^n \times \mathbb{B}^n \times \mathbb{B}^{32} \to \mathbb{B}^n
\end{cases}
\quad .
\tag{1.6}
\]

\(\mathbf{F}\) is used to compute the nodes in the hash chains corresponding to the one-time signatures (see Line 5 of Algorithm 7) and the leaves of the `PORS` tree (see Line 6 and Line 11 of Algorithm 17). \(\mathbf{H}\) is used to compute the non-leaf nodes of `XMSS` trees and `PORS` trees (see Line 11 of Algorithm 11 and Line 17 of Algorithm 17). \(\mathbf{H}_{\mathtt{PORS}}\) is used to compute an intermediate hash value during the signing process of the `PORS+FP` few-time signature (see Line 5 of Algorithm 19). \(\mathbf{T}_{\mathtt{len}}\) is used to compute the compression value of the end nodes of the hash chains for a one-time signature (see Line 13 of Algorithm 8), which is also a leaf node of an `XMSS` tree (see Line 4 of Algorithm 11). \(\mathbf{H}_{\mathtt{MSG}}\) is used to compute a digest for a message during the randomized Hash-and-Sign paradigm (see Line 4 of Algorithm 23). \(\mathbf{PRF}_{\mathtt{MSG}}\) is used to compute a random input value for \(\mathbf{H}_{\mathtt{MSG}}\) (see Line 3 of Algorithm 23). \(\mathbf{PRF}\) is used to generate the secret preimages of the one-time signature (see Line 7 of Algorithm 8) and the secret preimages of the `PORS+FP` few-time signature (see Line 5 of Algorithm 16). \(\mathbf{F}\), \(\mathbf{H}\), \(\mathbf{T}_{\mathtt{len}}\), and \(\mathbf{PRF}\) take a 32-byte data structure called address (the format of the address is specified in Section 1.5).

## 1.4 The `FlexTree` Hypertree

The `FlexTree` signature scheme can be described by a virtual hypertree as shown in Figure 1.4. The hypertree contains \(d\) layers. Layer 0 is the bottom layer and layer \(d - 1\) is the top layer. In each layer there are certain number of perfect binary trees with the same height called `XMSS` trees. Let \(h = h_0 + \cdots + h_{d-1}\) be the total height of the hypertree. In layer 0, there are \(2^{h-h_0}\) `XMSS` trees with height \(h_0\). In layer \(i\), there are \(2^{h-\sum_{u=0}^{i} h_u}\) `XMSS` trees with height \(h_i\). In layer \(d - 1\) (the top layer), there are exactly one `XMSS` tree with height \(h_{d-1}\). Each `XMSS` tree with height \(h_i\) has \(2^{h_i}\) leaves. Each leaf node corresponds to an instance of a one-time signature. Each leaf node in the bottom layer is associated with a `PORS` tree, and thus there are \(2^h\) `PORS` trees. Each `PORS` tree has \(t\) leaves and is of height \(\lceil \log_2 t \rceil\). In the hypertree, each `XMSS` tree in layer \(i\) is associated with a leaf node of an `XMSS` tree in layer \(i + 1\). Specifically, for \(0 \le i < d - 1\), the \(j\)-th `XMSS` tree \(\Phi_j^{(i)}\) in layer \(i\) is associated with the (\(j \bmod 2^{h_{i+1}}\))-th leaf node of the (\(j\) quo \(2^{h_{i+1}}\))-th `XMSS` tree in layer \(i{+}1\).

The secret key of `FlexTree` is \((\mathbf{SK}.\mathtt{seed}, \mathbf{SK}.\mathtt{prf}, \mathbf{PK}.\mathtt{root}, \mathbf{PK}.\mathtt{seed}) \in \mathbb{B}^n \times \mathbb{B}^n \times \mathbb{B}^n \times \mathbb{B}^n\), and the public key is \((\mathbf{PK}.\mathtt{root}, \mathbf{PK}.\mathtt{seed}) \in \mathbb{B}^n \times \mathbb{B}^n\), where \(\mathbf{SK}.\mathtt{seed}\) and \(\mathbf{SK}.\mathtt{prf}\) are private, \(\mathbf{PK}.\mathtt{root}\) is the root of the `XMSS` tree in the top layer, and \(\mathbf{PK}.\mathtt{seed}\) is public. To

<!-- PDF page 22 -->

sign a message \(\mathsf{msg} \in \mathbb{F}_2^*\), we first compute

\[
\begin{cases}
\mathbf{R} = \mathbf{PRF}_{\mathtt{MSG}}(\mathbf{SK}.\mathtt{prf}, \mathtt{optRand}, \mathsf{msg}) \\
\mathtt{digest} = \mathbf{H}_{\mathtt{MSG}}(\mathbf{R}, \mathbf{PK}.\mathtt{seed}, \mathbf{PK}.\mathtt{root}, \mathsf{msg})
\end{cases}
,
\]

where `optRand` is \(\mathbf{PK}.\mathtt{seed}\) or a fresh random value. For the former case, `FlexTree` is a deterministic signature. Then, we divide the \(m\)-byte `digest` into three segments. The size of the 0th segment is \(\lceil \frac{h-h'}{8} \rceil\)-byte, the size of the 1st segment is \(\lceil \frac{h'}{8} \rceil\)-byte, and the size of the 2nd segment is \(n\)-byte. The 0th segment is used to select one `XMSS` tree in the bottom layer, and the 1st segment is used to select one leaf of the selected `XMSS` tree. Let \(\mathsf{md}\) be the 2nd segment. Let the selected leaf node be the `idxLeaf`-th leaf of the `idxTree`-th `XMSS` tree in the bottom layer. Denote the \(j\)-th `XMSS` tree in layer \(i\) by \(\Phi_j^{(i)}\). We first sign \(\mathsf{md}\) with the `PORS+FP` instance associated with the \(t_0\)-th leaf of the `XMSS` tree \(\Phi_{j_0}^{(0)}\), where \(j_0 = \)`idxTree`，\(t_0 = \)`idxLeaf`. Next, we sign the public key of the `PORS+FP` instance with the OTS corresponding to the \(t_0\)-th leaf node of \(\Phi_{j_0}^{(0)}\). Then, we sign the root of \(\Phi_{j_0}^{(0)}\) with the OTS corresponding to the \(t_1\)-th leaf node of \(\Phi_{j_1}^{(1)}\), \(\cdots\), and sign the root of \(\Phi_{j_{d-3}}^{(d-3)}\) with the OTS corresponding to the \(t_{d-2}\)-th leaf node of \(\Phi_{j_{d-2}}^{(d-2)}\). Finally, we sign the root of \(\Phi_{j_{d-2}}^{(d-2)}\) with the OTS corresponding to the \(t_{d-1}\)-th leaf node of \(\Phi_{j_{d-1}}^{(d-1)}\), where \(j_{k+1} = j_k\) quo \(2^{h_{k+1}}\), and \(t_{k+1} = j_k\) mod \(2^{h_{k+1}}\) (\(0 \le k < d\)).

<!-- PDF page 23 -->

**Figure 1.4:** `FlexTree` hypertree

> **[Figure description]** Hypertree diagram with three stacked layers of perfect binary trees (grey circular nodes, unlabeled), separated by horizontal dashed lines, with a PORS tree at the bottom. Labels: "Layer 2" (right of the top tree), "Layer 1" (right of the middle tree), "Layer 0" (left, just below the second dashed line), "OTS" (three times, each beside a small grid of black dots), "PORS" (left of the bottom tree).
>
> - Layer 2: one binary tree of height 3 (1 root, 2, 4, and 8 leaves). The third leaf from the left (leaf index 2) is connected by a dashed line downward to an OTS.
> - OTS (between Layer 2 and Layer 1): 5 vertical chains, each with 4 black dots joined by thin vertical lines; the middle chain is connected with a dashed line up to the Layer 2 leaf and down to the root of the Layer 1 tree.
> - First dashed horizontal line separates Layer 2 from Layer 1.
> - Layer 1: one binary tree of height 4 (1 root, 2, 4, 8, and 16 leaves). Its 13th leaf from the left (leaf index 12) is connected by a dashed line downward to an OTS.
> - OTS (between Layer 1 and Layer 0): 5 vertical chains, each with 4 black dots; the middle chain is connected with a dashed line to the Layer 1 leaf above and to the root of the Layer 0 tree below.
> - Second dashed horizontal line separates Layer 1 from Layer 0.
> - Layer 0: one binary tree of height 4 (1 root, 2, 4, 8, and 16 leaves). Its 9th leaf from the left (leaf index 8) is connected by a dashed line downward to an OTS.
> - OTS (below Layer 0): 5 vertical chains, each with 4 black dots; the middle chain is connected with a dashed line to the Layer 0 leaf above and to the root of the PORS tree below.
> - PORS tree (small grey nodes labeled with their index within their level; leaves below are blue circles connected by upward arrows to the level-0 nodes):
>   - Root level: node 0.
>   - Next level: nodes 0, 1.
>   - Next level: nodes 0, 1, 2, 3.
>   - Next level: nodes 0, 1, 2, 3, 4, 5, 6, 7.
>   - Bottom node level: nodes 0, 1, 2, 3, 4, 5, 6, 7, 8, 9.
>   - Blue leaves: 10 blue leaves, each with an upward arrow to nodes 0 through 9 of the bottom node level; additionally three blue leaves with long upward arrows directly to node 5, node 6 and node 7 of the 8-node level.
>   - Parent structure: root 0 has children 0, 1; node 0 (level of 2) has children 0, 1 and node 1 has children 2, 3 (level of 4); node 0 of the 4-level has children 0, 1, node 1 has children 2, 3, node 2 has children 4, 5, node 3 has children 6, 7 (level of 8); node 0 has children 0, 1, node 1 has children 2, 3, node 2 has children 4, 5, node 3 has children 6, 7, node 4 has children 8, 9 (bottom level), while nodes 5, 6, 7 of the 8-node level have no node children and are fed directly by the blue leaves.

<!-- PDF page 24 -->

## 1.5 Address Scheme

The functions \(\mathbf{F}\), \(\mathbf{H}\), \(\mathbf{H}_{\mathtt{Root}}\), \(\mathbf{T}_{\mathtt{len}}\) and \(\mathbf{PRF}\) described in Section 1.3 take a 32-byte address ADRS as input. An ADRS consists of public values indicating the position of the data element within the virtual hypertree being computed by the functions. A different ADRS value is used for each call to each function. The structure of an ADRS conforms to word boundaries, with each word being 4 bytes long and the values of the data fields in ADRS are encoded as unsigned integers. There are 7 different types of addresses. These 7 types of ADRS share 3 common fields, including `layerAddr`, `treeAddr` and `addrType`. `layerAddr` \(\in \{0, \cdots, d - 1\}\) takes 4 bytes, encoding the layer number of the data element being computed, with 0th layer being the bottom layer and \((d - 1)\)-th layer being the top layer. `treeAddr` takes 12 bytes which indicates the index of the `XMSS` tree in a specific layer. If `layerAddr` \(= i\) for an address data structure, then the range of its `treeAddr` is \(\{0, 1, \cdots, 2^{h-\sum_{j=0}^{i} h_j} - 1\}\). `addrType` takes 4 bytes, indicating the type of the address, whose range is {`OTS_HASH` = `0x00`, `OTS_PK` = `0x01`, `XMSS_TREE` = `0x02`, `FTS_TREE` = `0x03`, `OTS_PRF` = `0x04`, `FTS_PRF` = `0x05`, `ROOT_HASH` = `0x06`}, where `OTS_HASH` = `0x00` corresponds to an OTS hash address (see Figure 1.5), `OTS_PRF` = `0x04` corresponds to an OTS secret key generation address (see Figure 1.6), `OTS_PK` = `0x01` corresponds to an OTS public key compression address (see Figure 1.7), `XMSS_TREE` = `0x02` corresponds to an `XMSS` tree hash address (see Figure 1.8), `FTS_TREE` = `0x03` corresponds to an FTS tree hash address (see Figure 1.9), `FTS_PRF` = `0x05` corresponds to an FTS secret key generation address (see Figure 1.10), and `ROOT_HASH` = `0x06` corresponds to a root hash address (see Figure 1.11).

**Figure 1.5:** OTS hash address

> **[Figure description]** Address layout of two rows of boxes. Top row: `layerAddr` (narrow box) and `treeAddr` (wide box spanning the remaining three columns). Bottom row, left to right: `addrType = 0x00`, `keyPairAddr`, `chainAddr`, `hashAddr`.

As shown in Figure 1.5, `addrType` = `OTS_HASH` = `0x00` for an OTS hash address. An OTS hash address is used as input to \(\mathbf{F}\) for computing the hash chains of OTS signatures (see Line 1 and Line 5 of Algorithm 7). Let `layerAddr` \(= i\). The value of `keyPairAddr` indicates the index of the leaf of an `XMSS` tree with which the OTS instance concerned is associated, and its range is \(\{0, 1, \cdots, 2^{h_i} - 1\}\). The value of `chainAddr` determines the index of the hash chain being computed, whose range is \(\{0, 1, \cdots, \mathtt{len} - 1\}\). Let `chainAddr` \(= j\). `hashAddr` indicated the relative position of a node being computed within a specific hash chain, whose range is \(\{0, 1, \cdots, w_j - 2\}\).

**Figure 1.6:** OTS secret key generation address

> **[Figure description]** Address layout of two rows of boxes. Top row: `layerAddr` (narrow box) and `treeAddr` (wide box spanning the remaining three columns). Bottom row, left to right: `addrType = 0x04`, `keyPairAddr`, `chainAddr`, `hashAddr = 0`.

As shown in Figure 1.6, `addrType` = `OTS_PRF` = `0x04` for an OTS secret key generation address. \(\mathbf{PRF}\) takes an OTS secret key generation address as input when computing the array of secret preimage elements of an OTS instance based on the secret seed \(\mathbf{SK}.\mathtt{seed}\) of the `FlexTree` secret key (see Line 3 and Line 7 of Algorithm 8). Let `layerAddr` \(= i\). For an OTS secret key generation address, the value of `keyPairAddr` indicates the index of the

<!-- PDF page 25 -->

leaf of an `XMSS` tree with which the OTS instance concerned is associated, whose range is \(\{0, 1, \cdots, 2^{h_i} - 1\}\). The value of `chainAddr` determines the index of the hash chain being computed, whose range is \(\{0, 1, \cdots, \mathtt{len} - 1\}\). The value of `hashAddr` is always set to 0 for an OTS secret key generation address.

**Figure 1.7:** OTS public key compression address

> **[Figure description]** Address layout of two rows of boxes. Top row: `layerAddr` (narrow box) and `treeAddr` (wide box spanning the remaining three columns). Bottom row, left to right: `addrType = 0x01`, `keyPairAddr`, \(padding = 0\) (this last box spans two columns).

As shown in Figure 1.7, `addrType` = `OTS_PK` = `0x01` for an OTS public key compression address. \(\mathbf{T}_{\mathtt{len}}\) takes an OTS public key compression address as input when compressing the end nodes of the hash chains of an OTS instance to an \(n\)-byte value, which corresponds to a leaf of an `XMSS` tree (see Line 11 and Line 13 of Algorithm 8). Let `layerAddr` \(= i\). For an OTS public key compression address, the value of `keyPairAddr` indicates the index of the leaf of an `XMSS` tree with which the OTS instance concerned is associated, whose range is \(\{0, 1, \cdots, 2^{h_i} - 1\}\). The last 8 bytes of the address ADRS are set to 0.

**Figure 1.8:** `XMSS` tree hash address

> **[Figure description]** Address layout of two rows of boxes. Top row: `layerAddr` (narrow box) and `treeAddr` (wide box spanning the remaining three columns). Bottom row, left to right: `addrType = 0x02`, \(padding = 0\), `treeHeight`, `treeIndex`.

As shown in Figure 1.8, `addrType` = `XMSS_TREE` = `0x02` for an `XMSS` tree hash address. To construct the `XMSS` trees in the `FlexTree` hypertree, \(\mathbf{H}\) takes an `XMSS` tree hash address as input (see Line 8 and Line 11 of Algorithm 11). Let `layerAddr` \(= i\). For an `XMSS` tree hash address, the value of `treeHeight` indicates the height of the nodes being computed by \(\mathbf{H}\) within an `XMSS` tree, whose range is \(\{1, \cdots, h_i\}\). The height of the root node is \(h_i\). The nodes with height 0 (i.e., the leaves) are not computed by \(\mathbf{H}\). Instead, they are computed with \(\mathbf{F}\). The value of `treeIndex` determines the position of the node being computed within the \(\hbar\)-th level (formed by the nodes with height \(\hbar\)) of an `XMSS` tree, whose range is \(\{0, \cdots, 2^{h_i-\hbar} - 1\}\).

**Figure 1.9:** FTS tree hash address

> **[Figure description]** Address layout of two rows of boxes. Top row: `layerAddr` (narrow box) and `treeAddr` (wide box spanning the remaining three columns). Bottom row, left to right: `addrType = 0x03`, `keyPairAddr`, `treeHeight`, `treeIndex`.

As shown in Figure 1.9, `addrType` = `FTS_TREE` = `0x03` for an FTS tree hash address. \(\mathbf{H}\) or \(\mathbf{F}\) takes an FTS tree hash address as input to compute the nodes of an FTS tree, where \(\mathbf{H}\) is used to compute the interior nodes and \(\mathbf{F}\) is used to compute the leaf nodes (see Algorithm 17). For an FTS tree hash address, `layerAddr` \(= 0\), `treeAddr` \(\in \{0, \cdots, 2^{h-h_0} - 1\}\), and the value of `keyPairAddr` indicates the index of the leaf of an `XMSS` tree with which the FTS instance concerned is associated, whose range is \(\{0, 1, \cdots, 2^{h_0} - 1\}\). The value of `treeHeight` indicates the height of the node being computed within an FTS tree, whose range is \(\{0, \cdots, h_{\mathtt{PORS}}\}\). Note that the height of the root node is \(h_{\mathtt{PORS}}\) and the nodes with

<!-- PDF page 26 -->

height 0 are leaf nodes. Let `treeHeight` \(= \hbar\). The value of `treeIndex` indicates the position of the node being computed within a specific level, whose range is \(\{0, \cdots, 2^{h_{\mathtt{PORS}}-\hbar} - 1\}\) for \(\hbar > 0\) and \(\{0, \cdots, 2s - 1\}\) for \(\hbar = 0\).

**Figure 1.10:** FTS secret key generation address

> **[Figure description]** Address layout of two rows of boxes. Top row: `layerAddr` (narrow box) and `treeAddr` (wide box spanning the remaining three columns). Bottom row, left to right: `addrType = 0x05`, `keyPairAddr`, `treeHeight = 0`, `treeIndex`.

As shown in Figure 1.10, `addrType` = `FTS_PRF` = `0x05` for an FTS secret key generation address. \(\mathbf{PRF}\) takes an FTS secret key generation address as input to compute the secret values of an FTS instance (see Line 5 of Algorithm 16). For an FTS secret key generation address, `layerAddr` \(= 0\), `treeAddr` \(\in \{0, \cdots, 2^{h-h_0} - 1\}\), and `treeHeight` \(= 0\). The value of `keyPairAddr` indicates the index of the leaf of an `XMSS` tree with which the FTS instance concerned is associated, whose range is \(\{0, 1, \cdots, 2^{h_0} - 1\}\). The value of `treeIndex` indicates the index of the secret value being computed, whose range is \(\{0, \cdots, 2^{h_{\mathtt{PORS}}} - 1\}\).

**Figure 1.11:** Root hash address

> **[Figure description]** Address layout of two rows of boxes. Top row: `layerAddr` (narrow box) and `treeAddr` (wide box spanning the remaining three columns). Bottom row, left to right: `addrType = 0x06`, `keyPairAddr`, `counter`, \(padding = 0\).

As shown in Figure 1.11, `addrType` = `ROOT_HASH` = `0x06` for a root hash address. \(\mathbf{H}_{\mathtt{Root}}\) takes a root hash address as input when computing a digest of the root of an `XMSS` tree or FTS tree during the signing operation of a one-time signature. Let `layerAddr` \(= i\). For a root hash address, the value of `keyPairAddr` indicates the index of the leaf of a `XMSS` tree with which the OTS instance concerned is associated, whose range is \(\{0, 1, \cdots, 2^{h_i} - 1\}\). `counter` is initialized to 0 and incremented when \(\mathbf{H}_{\mathtt{Root}}\) is repeatedly applied.

## 1.6 Member Functions

If a complex data structure (e.g., an ADRS) contains a component `X`, then ADRS.`getX()` returns the value of `X`, and ADRS.`setX`(\(v\)) sets the component `X` in ADRS to the value held by \(v\). If a data structure \(s\) contains multiple instances of `X`, then \(s\).`getX`(\(i\)) returns the value of the \(i\)-th instance of `X` in \(s\). Whenever the type in an address changes, the final 12 bytes of the address are initialized to zero. The member function ADRS.`setTypeAndClear`(\(Z\)) for addresses sets the type of the ADRS to \(Z\) and sets the final 12 bytes of the ADRS to zero. Table 1.1 shows the member functions that operates on addresses.

The functions employed in `FlexTree-160` and `FlexTree-256` make use of a compressed version of ADRS. A compressed address (\(\mathrm{ADRS}^c\)) is a 22-byte string that is the same as an ADRS with the exceptions that the encodings of the layer address and type are reduced to one byte each and the encoding of the tree address is reduced to eight bytes (i.e., \(\mathrm{ADRS}^c = \mathrm{ADRS}[3] \parallel \mathrm{ADRS}[8 : 16] \parallel \mathrm{ADRS}[19] \parallel \mathrm{ADRS}[20 : 32]\)). The member functions for compressed addresses are shown in Table 1.2.

<!-- PDF page 27 -->

**Table 1.1:** Member functions for addresses

| Member function | Functionality |
| --- | --- |
| ADRS.`setLayerAddress`(\(i\)) | \(\mathrm{ADRS} \leftarrow \mathtt{toByte}(i, 4) \parallel \mathrm{ADRS}[4 : 32]\) |
| ADRS.`setTreeAddress`(\(i\)) | \(\mathrm{ADRS} \leftarrow \mathrm{ADRS}[0 : 4] \parallel \mathtt{toByte}(i, 12) \parallel \mathrm{ADRS}[16 : 32]\) |
| ADRS.`setTypeAndClear`(\(Y\)) | \(\mathrm{ADRS} \leftarrow \mathrm{ADRS}[0 : 16] \parallel \mathtt{toByte}(Y, 4) \parallel \mathtt{toByte}(0, 12)\) |
| ADRS.`setKeyPairAddress`(\(i\)) | \(\mathrm{ADRS} \leftarrow \mathrm{ADRS}[0 : 20] \parallel \mathtt{toByte}(i, 4) \parallel \mathrm{ADRS}[24 : 32]\) |
| ADRS.`setChainAddress`(\(i\)) | \(\mathrm{ADRS} \leftarrow \mathrm{ADRS}[0 : 24] \parallel \mathtt{toByte}(i, 4) \parallel \mathrm{ADRS}[28 : 32]\) |
| ADRS.`setTreeHeight`(\(i\)) | \(\mathrm{ADRS} \leftarrow \mathrm{ADRS}[0 : 24] \parallel \mathtt{toByte}(i, 4) \parallel \mathrm{ADRS}[28 : 32]\) |
| ADRS.`setHashAddress`(\(i\)) | \(\mathrm{ADRS} \leftarrow \mathrm{ADRS}[0 : 28] \parallel \mathtt{toByte}(i, 4)\) |
| ADRS.`setTreeIndex`(\(i\)) | \(\mathrm{ADRS} \leftarrow \mathrm{ADRS}[0 : 28] \parallel \mathtt{toByte}(i, 4)\) |
| ADRS.`setCounter`(\(i\)) | \(\mathrm{ADRS} \leftarrow \mathrm{ADRS}[0 : 28] \parallel \mathtt{toByte}(i, 4) \parallel \mathrm{ADRS}[28 : 32]\) |
| ADRS.`counterIncrement`() | \(\mathrm{ADRS}[24 : 28] \leftarrow \mathtt{toByte}(\mathtt{toInt}(\mathrm{ADRS}[24 : 28]) + 1, 4)\) |
| \(i \leftarrow\) ADRS.`getLayerAddress`() | \(i \leftarrow \mathtt{toInt}(\mathrm{ADRS}[0 : 4], 4)\) |
| \(i \leftarrow\) ADRS.`getKeyPairAddress`() | \(i \leftarrow \mathtt{toInt}(\mathrm{ADRS}[20 : 24], 4)\) |
| \(i \leftarrow\) ADRS.`getTreeIndex`() | \(i \leftarrow \mathtt{toInt}(\mathrm{ADRS}[28 : 32], 4)\) |
| \(i \leftarrow\) ADRS.`getCounter`() | \(i \leftarrow \mathtt{toInt}(\mathrm{ADRS}[24 : 28], 4)\) |

**Table 1.2:** Member functions for compressed addresses

| Member function | Functionality |
| --- | --- |
| ADRS.`setLayerAddress`(\(i\)) | \(\mathrm{ADRS} \leftarrow \mathtt{toByte}(i, 1) \parallel \mathrm{ADRS}[1 : 22]\) |
| ADRS.`setTreeAddress`(\(i\)) | \(\mathrm{ADRS} \leftarrow \mathrm{ADRS}[0 : 1] \parallel \mathtt{toByte}(i, 8) \parallel \mathrm{ADRS}[9 : 22]\) |
| ADRS.`setTypeAndClear`(\(Y\)) | \(\mathrm{ADRS} \leftarrow \mathrm{ADRS}[0 : 9] \parallel \mathtt{toByte}(Y, 1) \parallel \mathtt{toByte}(0, 12)\) |
| ADRS.`setKeyPairAddress`(\(i\)) | \(\mathrm{ADRS} \leftarrow \mathrm{ADRS}[0 : 10] \parallel \mathtt{toByte}(i, 4) \parallel \mathrm{ADRS}[14 : 22]\) |
| ADRS.`setChainAddress`(\(i\)) | \(\mathrm{ADRS} \leftarrow \mathrm{ADRS}[0 : 14] \parallel \mathtt{toByte}(i, 4) \parallel \mathrm{ADRS}[18 : 22]\) |
| ADRS.`setTreeHeight`(\(i\)) | \(\mathrm{ADRS} \leftarrow \mathrm{ADRS}[0 : 14] \parallel \mathtt{toByte}(i, 4) \parallel \mathrm{ADRS}[18 : 22]\) |
| ADRS.`setHashAddress`(\(i\)) | \(\mathrm{ADRS} \leftarrow \mathrm{ADRS}[0 : 18] \parallel \mathtt{toByte}(i, 4)\) |
| ADRS.`setTreeIndex`(\(i\)) | \(\mathrm{ADRS} \leftarrow \mathrm{ADRS}[0 : 18] \parallel \mathtt{toByte}(i, 4)\) |
| \(i \leftarrow\) ADRS.`getLayerAddress`() | \(i \leftarrow \mathtt{toInt}(\mathrm{ADRS}[0 : 4], 4)\) |
| ADRS.`setCounter`(\(i\)) | \(\mathrm{ADRS} \leftarrow \mathrm{ADRS}[0 : 14] \parallel \mathtt{toByte}(i, 4) \parallel \mathrm{ADRS}[18 : 22]\) |
| ADRS.`counterIncrement`() | \(\mathrm{ADRS}[14 : 18] \leftarrow \mathtt{toByte}(\mathtt{toInt}(\mathrm{ADRS}[14 : 18]) + 1, 4)\) |
| \(i \leftarrow\) ADRS.`getKeyPairAddress`() | \(i \leftarrow \mathtt{toInt}(\mathrm{ADRS}[10 : 14], 4)\) |
| \(i \leftarrow\) ADRS.`getTreeIndex`() | \(i \leftarrow \mathtt{toInt}(\mathrm{ADRS}[18 : 22], 4)\) |
| \(i \leftarrow\) ADRS.`getCounter`() | \(i \leftarrow \mathtt{toInt}(\mathrm{ADRS}[14 : 18], 4)\) |

## 1.7 The One-time Signature (OTS) Scheme

This section presents the inhomogeneous \(\mathtt{WOTS}^{\mathtt{C}}\) one-time signature scheme, which is an inhomogeneous variant [2] of \(\mathtt{WOTS}^{\mathtt{C}}\) [3]. Inhomogeneous \(\mathtt{WOTS}^{\mathtt{C}}\) uses four parameters, including \(n\), \(z_b\), `len`, and \(\mathbf{w} = (w_0, \cdots, w_{\mathtt{len}-1})\). The security parameter \(n\) is the length in bytes of the messages that may be signed as well as the length of the private key elements, public key elements, and signature elements. The third parameter `len` indicates the number of hash chains as well as the number of \(n\)-byte private key elements in the inhomogeneous \(\mathtt{WOTS}^{\mathtt{C}}\). \(\mathbf{w} = (w_0, \cdots, w_{\mathtt{len}-1})\) is the generalized Winternitz parameter, indicating that there are \(w_j\) nodes in the \(j\)-th hash chain. When we sign the root of an `XMSS` or `PORS` tree with inhomogeneous \(\mathtt{WOTS}^{\mathtt{C}}\), we need to repeatedly hash the root with a hash function until the highest \(z_b\)-bit segment of the output is \(0^{z_b}\) and for the string \(\mathbf{y} \in \mathbb{F}_2^{8n-z_b}\) formed by the least

<!-- PDF page 28 -->

significant \(8n - z_b\) bits of the output,

\[
\mathbf{x} = (x_0, \cdots, x_{\mathtt{len}-1}) = \mathtt{IntSeq}_{\mathbf{w}}(\mathbf{y}) \in \mathcal{C}_{\mathsf{s}} \left( \prod_{j=0}^{l-1} [w_j] \right),
\]

where \(\mathsf{s} = \left\lfloor \frac{(w_0-1)+\cdots+(w_{\mathtt{len}-1}-1)}{2} \right\rfloor\) and \(\log_2 w_0 + \cdots + \log_2 w_{\mathtt{len}-1} = 8n - z_b\).

An inhomogeneous \(\mathtt{WOTS}^{\mathtt{C}}\) private key consists of `len` secret \(n\)-byte values. In `FlexTree`, these are all generated from an \(n\)-byte secret seed \(\mathbf{SK}.\mathtt{seed}\) using \(\mathbf{PRF}\). Hash chains of different lengths are then created from the secret values using a chaining function, and the end nodes from each of the chains are hashed to derive the inhomogeneous \(\mathtt{WOTS}^{\mathtt{C}}\) public key. The hash chains are computed by the `chain` function given by Algorithm 7. The `chain` function takes an \(n\)-byte string \(\mathfrak{n}\) and integers \(s\) and \(i\) (where \(i + s < w\)) as input and returns the result of iterating a hash function \(\mathbf{F}\) on the input \(s\) times, starting from an index of \(i\). The `chain` function also requires as input \(\mathbf{PK}.\mathtt{seed}\), which is part of the `FlexTree` public key, and an address ADRS. The type in ADRS must be set to `OTS_HASH`, and the layer address, tree address, key pair address, and chain address must be set to the address of the chain being computed. The `chain` function updates the hash address in ADRS with each iteration to specify the current position in the chain prior to ADRS's use in \(\mathbf{F}\).

**Algorithm 7:** `chain`(\(\mathfrak{n}, i, s, \mathbf{PK}.\mathtt{seed}\), ADRS)

**Input:** An \(n\)-byte element \(\mathfrak{n}\), starting index \(i\), number of steps \(s\), the public seed \(\mathbf{PK}.\mathtt{seed}\), and the address ADRS \
**Output:** An \(n\)-byte element (a node of the hash chain) \
1: **ASSERT** ADRS.`addrType` = `OTS_Hash` \
2: \(tmp \leftarrow \mathfrak{n}\) \
3: **for** \(j\) from \(i\) to \(i + s - 1\) **do** \
4: &emsp;ADRS.`setHashAddress`(\(j\)) \
5: &emsp;\(tmp \leftarrow \mathbf{F}(\mathbf{PK}.\mathtt{seed}, \text{ADRS}, tmp)\) \
6: **return** \(tmp\)

### 1.7.1 OTS Public Key Generation

The \(\mathtt{pkGen}_{\mathtt{OTS}}\) function given by Algorithm 8 generates the \(\mathtt{WOTS}^{\mathtt{C}}\) public keys. It takes \(\mathbf{SK}.\mathtt{seed}\) and \(\mathbf{PK}.\mathtt{seed}\) from the \(\mathtt{WOTS}^{\mathtt{C}}\) private key and an address as input. The type in the address ADRS must be set to `OTS_HASH`, and the layer address, tree address, and key pair address must encode the address of the \(\mathtt{WOTS}^{\mathtt{C}}\) public key to be generated. Lines 5 through 9 in Algorithm 8 generate the end nodes of the hash chains. For each of the `len` end nodes, the corresponding secret value is generated in line 7, and the `chain` function is called to compute the end node of the hash chain. Once the `len` end nodes are computed, they are compressed into a single \(n\)-byte value in lines 10 through 13.

### 1.7.2 OTS Signature Generation

An inhomogeneous \(\mathtt{WOTS}^{\mathtt{C}}\) signature is a \((n^{\mathtt{OTS}}_{\mathtt{ctr}} + \mathtt{len} \cdot n)\)-byte string, containing an \(n^{\mathtt{OTS}}_{\mathtt{ctr}}\)-byte counter and an array of `len` \(n\)-byte strings as shown in Figure 1.12. The \(\mathtt{Sign}_{\mathtt{OTS}}\) function

<!-- PDF page 29 -->

**Algorithm 8:** \(\mathtt{pkGen}_{\mathtt{OTS}}(\mathbf{SK}.\mathtt{seed}, \mathbf{PK}.\mathtt{seed}, \text{ADRS})\)

**Input:** Secret seed \(\mathbf{SK}.\mathtt{seed}\), public seed \(\mathbf{PK}.\mathtt{seed}\), the address ADRS \
**Output:** The \(n\)-byte public key of the OTS (a leaf node of an `XMSS` tree) \
1: **ASSERT** ADRS.`addrType` = `OTS_Hash` \
2: \(\mathsf{skADRS} \leftarrow\) ADRS \
3: \(\mathsf{skADRS}\).`setTypeAndClear`(`OTS_PRF`) \
4: \(\mathsf{skADRS}\).`setKeyPairAddress`(ADRS.`getKeyPairAddress`()) \
5: **for** \(i\) from 0 to \(\mathtt{len} - 1\) **do** \
6: &emsp;\(\mathsf{skADRS}\).`setChainAddress`(\(i\)) \
7: &emsp;\(sk \leftarrow \mathbf{PRF}(\mathbf{PK}.\mathtt{seed}, \mathbf{SK}.\mathtt{seed}, \mathsf{skADRS})\) \
8: &emsp;ADRS.`setChainAddress`(\(i\)) \
9: &emsp;\(tmp[i] \leftarrow \mathtt{chain}(sk, 0, w_i - 1, \mathbf{PK}.\mathtt{seed}, \text{ADRS})\) \
10: \(\mathsf{otspkADRS} \leftarrow\) ADRS \
11: \(\mathsf{otspkADRS}\).`setTypeAndClear`(`OTS_PK`) \
12: \(\mathsf{otspkADRS}\).`setKeyPairAddress`(ADRS.`getKeyPairAddress`()) \
13: \(pk \leftarrow \mathbf{T}_{\mathtt{len}}(\mathbf{PK}.\mathtt{seed}, \mathsf{otspkADRS}, tmp)\) \
14: **return** \(pk\)

**Figure 1.12:** Inhomogeneous \(\mathtt{WOTS}^{\mathtt{C}}\) signature data format

> **[Figure description]** Signature layout as a single-column stack of four boxes, top to bottom:
>
> | Field | Size |
> | --- | --- |
> | \(\mathtt{ctr}_{\mathtt{OTS}}\) | (4 bytes) |
> | One node in chain 0 | (\(n\) bytes) |
> | \(\cdots\ \cdots\) | |
> | One node in chain \(\mathtt{len} - 1\) | (\(n\) bytes) |

given by Algorithm 9 generates the inhomogeneous \(\mathtt{WOTS}^{\mathtt{C}}\) signature. In addition to the \(n\)-byte message to be signed, \(\mathtt{Sign}_{\mathtt{OTS}}\) takes \(\mathbf{SK}.\mathtt{seed}\) and \(\mathbf{PK}.\mathtt{seed}\) from the `FlexTree` private key and an address as input. The type in the address ADRS must be set to `OTS_HASH`, and the layer address, tree address, and key pair address must encode the address of the \(\mathtt{WOTS}^{\mathtt{C}}\) key that is used to sign the message. Firstly, \(\mathtt{Sign}_{\mathtt{OTS}}\) repeatedly hash the \(n\)-byte message \(\mathfrak{n}\) with a counter encoded in an address to obtain the output `digest` until the conditions

\[
\begin{cases}
\mathtt{leadingBits}(\mathtt{digest}, z_b) = 0^{z_b} \\
\mathtt{IntSeq}_{\mathbf{w}}(\mathtt{trailingBits}(\mathtt{digest}, 8n - z_b)) \in \mathcal{C}_{\mathsf{s}}(\prod_{j=0}^{l-1} [w_j])
\end{cases}
\tag{1.7}
\]

are fulfilled (Lines 4 through 8). Then, the least significant \((8n - z_b)\)-bit segment of `digest` is encoded into a vector \((s_0, \cdots, s_{\mathtt{len}-1})\) of `len` integers in \([w_0] \times \cdots [w_{\mathtt{len}-1}]\) (Line 10). For each of the `len` integers, Lines 15 through 18 compute the node in the hash chain that corresponds to the integer. The inhomogeneous \(\mathtt{WOTS}^{\mathtt{C}}\) signature contains the \(n^{\mathtt{OTS}}_{\mathtt{ctr}}\)-byte counter and the `len` computed \(n\)-byte nodes.

<!-- PDF page 30 -->

**Algorithm 9:** \(\mathtt{Sign}_{\mathtt{OTS}}(\mathfrak{n}, \mathbf{SK}.\mathtt{seed}, \mathbf{PK}.\mathtt{seed}, \text{ADRS})\)

**Input:** An \(n\)-byte element \(\mathfrak{n}\) (typically the root of an `XMSS` tree or `PORS` tree), Secret seed \(\mathbf{SK}.\mathtt{seed}\), public seed \(\mathbf{PK}.\mathtt{seed}\), and the address ADRS \
**Output:** OTS signature \
1: \(\mathsf{rootHashAddr} \leftarrow\) ADRS \
2: \(\mathsf{rootHashAddr}\).`setTypeAndClear`(`ROOT_HASH`) \
3: \(\mathsf{rootHashAddr}\).`setKeyPairAddress`(ADRS.`getKeyPairAddress`()) \
4: \(\mathtt{digest} \leftarrow \mathbf{H}_{\mathtt{Root}}(\mathbf{PK}.\mathtt{seed}, \mathsf{rootHashAddr}, \mathfrak{n})\) \
5: \(\mathsf{cs} \leftarrow \left\lfloor \frac{(w_0-1)+\cdots+(w_{\mathtt{len}-1}-1)}{2} \right\rfloor\) \
6: **while** \(\mathtt{leadingBits}(\mathtt{digest}, z_b) \ne 0^{z_b}\) or \(\mathtt{IntSeq}_{\mathbf{w}}(\mathtt{trailingBits}(\mathtt{digest}, 8n - z_b)) \notin \mathcal{C}_{\mathsf{s}}(\prod_{j=0}^{l-1} [w_j])\) **do** \
7: &emsp;\(\mathsf{rootHashAddr}\).`counterIncrement`() \
8: &emsp;\(\mathsf{digest} \leftarrow \mathbf{H}_{\mathtt{Root}}(\mathbf{PK}.\mathtt{seed}, \mathsf{rootHashAddr}, \mathfrak{n})\) \
9: \(ctr \leftarrow \mathsf{rootHashAddr}\).`getCounter`() \
10: \((s_0, \cdots, s_{\mathtt{len}-1}) \leftarrow \mathtt{IntSeq}_{\mathbf{w}}(\mathtt{trailingBits}(\mathtt{digest}, 8n - z_b))\) \
11: \(\mathsf{skADRS} \leftarrow\) ADRS \
12: \(\mathsf{skADRS}\).`setTypeAndClear`(`OTS_PRF`) \
13: \(\mathsf{skADRS}\).`setKeyPairAddress`(ADRS.`getKeyPairAddress`()) \
14: **for** for \(i\) from 0 to \(\mathtt{len} - 1\) **do** \
15: &emsp;\(\mathsf{skADRS}\).`setChainAddress`(\(i\)) \
16: &emsp;\(sk \leftarrow \mathbf{PRF}(\mathbf{PK}.\mathtt{seed}, \mathbf{SK}.\mathtt{seed}, \mathsf{skADRS})\) \
17: &emsp;ADRS.`setChainAddress`(\(i\)) \
18: &emsp;\(sig[i] \leftarrow \mathtt{chain}(sk, 0, s_i, \mathbf{PK}.\mathtt{seed}, \text{ADRS})\) \
19: **return** \(ctr \parallel sig\)

### 1.7.3 Computing an OTS Public Key From a Signature

Verifying a \(\mathtt{WOTS}^{\mathtt{C}}\) signature involves computing a public-key value from a message and signature value. Verification succeeds if the correct public-key value is computed, which is determined by using the computed public-key value along with other information to compute a candidate \(\mathbf{PK}.\mathtt{root}\) value and then comparing that value to the known value of \(\mathbf{PK}.\mathtt{root}\) from the `FlexTree` public key. This section describes \(\mathtt{pkFromSig}_{\mathtt{OTS}}\) (Algorithm 10), a function that computes a candidate \(\mathtt{WOTS}^{\mathtt{C}}\) public key from a \(\mathtt{WOTS}^{\mathtt{C}}\) signature and corresponding message.

In addition to an \(n\)-byte message \(M\) and a \((n^{\mathtt{OTS}}_{\mathtt{ctr}} + \mathtt{len} \cdot n)\)-byte signature \(\mathbf{SIG}_{\mathtt{OTS}}\), which is interpreted as a \(n^{\mathtt{OTS}}_{\mathtt{ctr}}\)-byte counter concatenated with an array of `len` \(n\)-byte strings, the \(\mathtt{pkFromSig}_{\mathtt{OTS}}\) function takes \(\mathbf{PK}.\mathtt{seed}\) from the `FlexTree` public key and an address as input. The type of the address ADRS must be set to `OTS_HASH`, and the layer address, tree address, and key pair address must encode the address of the \(\mathtt{WOTS}^{\mathtt{C}}\) key that was used to sign the message.

Lines 1 and 2 of Algorithm 10 extract the counter and array of `len` \(n\)-byte hash chain nodes. Lines 8 through 10 compute the end nodes for each of the chains using the signature value as the starting point and the message value to determine the number of iterations

<!-- PDF page 31 -->

that need to be performed to get to the end node. Finally, the computed end nodes are compressed by Line 14.

**Algorithm 10:** \(\mathtt{pkFromSig}_{\mathtt{OTS}}(\mathbf{SIG}_{\mathtt{OTS}}, M, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS})\)

**Input:** OTS signature \(\mathbf{SIG}_{\mathtt{OTS}}\), message \(M\), public seed \(\mathbf{PK}.\mathtt{seed}\), and the address ADRS \
**Output:** The OTS public key derived from \(\mathbf{SIG}_{\mathtt{OTS}}\) \
1 \(\mathsf{ctr} \leftarrow \mathbf{SIG}_{\mathtt{OTS}}.\mathsf{getCounter}()\) \
2 \(sig \leftarrow \mathbf{SIG}_{\mathtt{OTS}}.\mathsf{getNodeArray}()\) \
3 \(\mathsf{rootHashAddr} \leftarrow \mathrm{ADRS}\) \
4 \(\mathsf{rootHashAddr}.\mathsf{setTypeAndClear}(\mathtt{ROOT\_HASH})\) \
5 \(\mathsf{rootHashAddr}.\mathsf{setKeyPairAddress}(\mathrm{ADRS}.\mathsf{getKeyPairAddress}())\) \
6 \(\mathtt{digest} \leftarrow \mathbf{H}_{\mathtt{Root}}(\mathbf{PK}.\mathtt{seed}, \mathsf{rootHashAddr}, M)\) \
7 \((s_0, \cdots, s_{\mathtt{len}-1}) \leftarrow \mathtt{IntSeq}_{\mathbf{w}}(\mathtt{trailingBits}(\mathtt{digest}, 8n - z_b))\) \
8 **for** for \(i\) from 0 to \(\mathtt{len} - 1\) **do** \
9 &emsp;\(\mathrm{ADRS}.\mathsf{setChainAddress}(i)\) \
10 &emsp;\(tmp[i] \leftarrow \mathtt{chain}(sig[i], s_i, w - 1 - s_i, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS})\) \
11 \(\mathsf{otspkADRS} \leftarrow \mathrm{ADRS}\) \
12 \(\mathsf{otspkADRS}.\mathsf{setTypeAndClear}(\mathtt{OTS\_PK})\) \
13 \(\mathsf{otspkADRS}.\mathsf{setKeyPairAddress}(\mathrm{ADRS}.\mathsf{getKeyPairAddress}())\) \
14 \(pk_{\mathtt{OTS}} \leftarrow \mathbf{T}_{\mathtt{len}}(\mathbf{PK}.\mathtt{seed}, \mathsf{otspkADRS}, tmp)\) \
15 **return** \(pk_{\mathtt{OTS}}\)

## 1.8 eXtended Merkle Signature Scheme (XMSS)

An XMSS tree in layer \(i\) has \(2^{h_i}\) leaves with each one being the public key of an inhomogeneous \(\mathtt{WOTS}^{\mathsf{C}}\) one-time signature. It allows the leaf nodes to be authenticated using a single \(n\)-byte XMSS public key (i.e., the root of the XMSS tree). An XMSS signature is \(n^{\mathtt{OTS}}_{\mathtt{ctr}} + \mathtt{len} \cdot n + h_i \cdot n\) bytes in length and consists of an inhomogeneous \(\mathtt{WOTS}^{\mathsf{C}}\) signature and an authentication path as illustrated in Figure 1.13. The authentication path is an array of nodes from the Merkle tree – one from each level of the tree, except for the root – that allows the verifier to compute the root of the XMSS tree when used in conjunction with the public key of the one-time signature.

**Figure 1.13:** XMSS signature data format for the \(i\)-th layer

> **[Figure description]** A vertical stack of four boxes, top to bottom:
>
> 1. \(\mathbf{SIG}_{\mathtt{OTS}}\) \((4 + \mathtt{len} \cdot n\) bytes)
> 2. The 0-th element of \(\mathbf{AUTH}\) \((n\) bytes)
> 3. \(\cdots\ \cdots\)
> 4. The \((h_i - 1)\)-th element of \(\mathbf{AUTH}\) \((n\) bytes)

<!-- PDF page 32 -->

### 1.8.1 Generating a Merkle Hash Tree

The `xmssNode` function (Algorithm 11) computes the nodes of an XMSS tree. The `xmssNode` function takes as input \(\mathbf{SK}.\mathtt{seed}\) and \(\mathbf{PK}.\mathtt{seed}\) from the private key, a target node index \(i\) (the index of the node being computed), a target node height \(z\) (the height within the Merkle tree of the node being computed) and an address. The address ADRS must have the layer address and tree address set to the XMSS tree within which the node is being computed.

Each node in an XMSS tree is the root of a subtree, and Algorithm 11 computes the root of the subtree recursively. If the subtree consists of a single leaf node, then the function simply returns the value of the corresponding \(\mathtt{WOTS}^{\mathsf{C}}\) public key (Lines 2 through 4). Otherwise, the function computes the roots of the left subtree (Line 6) and right subtree (Line 7) and hashes them together (Line 11).

**Algorithm 11:** \(\mathtt{xmssNode}(\mathbf{SK}.\mathtt{seed}, i, z, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS})\)

**Input:** Secret \(\mathbf{SK}.\mathtt{seed}\), target node index \(i\), target node height \(z\), public seed \(\mathbf{PK}.\mathtt{seed}\), address ADRS \
**Output:** \(n\)-byte XMSS tree node \
1 **if** \(z = 0\) **then** \
2 &emsp;\(\mathrm{ADRS}.\mathtt{setTypeAndClear}(\mathtt{OTS\_HASH})\) \
3 &emsp;\(\mathrm{ADRS}.\mathtt{setKeyPairAddress}(i)\) \
4 &emsp;\(node \leftarrow \mathtt{pkGen}_{\mathtt{OTS}}(\mathbf{SK}.\mathtt{seed}, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS})\) \
5 **else** \
6 &emsp;\(lnode \leftarrow \mathtt{xmssNode}(\mathbf{SK}.\mathtt{seed}, 2i, z - 1, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS})\) \
7 &emsp;\(rnode \leftarrow \mathtt{xmssNode}(\mathbf{SK}.\mathtt{seed}, 2i + 1, z - 1, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS})\) \
8 &emsp;\(\mathrm{ADRS}.\mathtt{setTypeAndClear}(\mathtt{XMSS\_TREE})\) \
9 &emsp;\(\mathrm{ADRS}.\mathtt{setTreeHeight}(z)\) \
10 &emsp;\(\mathrm{ADRS}.\mathtt{setTreeIndex}(i)\) \
11 &emsp;\(node \leftarrow \mathbf{H}(\mathbf{PK}.\mathtt{seed}, \mathrm{ADRS}, lnode \parallel rnode)\) \
12 **return** \(node\)

### 1.8.2 Generating an XMSS Signature

The \(\mathtt{Sign}_{\mathtt{XMSS}}\) function (Algorithm 12) creates an XMSS signature on an \(n\)-byte message \(M\) by creating an authentication path (Lines 3 through 4) and signing \(M\) with the appropriate \(\mathtt{WOTS}^{\mathsf{C}}\) key (Lines 5 through 7). In addition to \(M\), \(\mathtt{Sign}_{\mathtt{XMSS}}\) takes \(\mathbf{SK}.\mathtt{seed}\) and \(\mathbf{PK}.\mathtt{seed}\) from the `FlexTree` private key, an address, and an index as input. The address ADRS must have the layer address and tree address set to the XMSS key that is being used to sign the message, and the index `idx` must be the index of the \(\mathtt{WOTS}^{\mathsf{C}}\) key within the XMSS tree that will be used to sign the message. The authentication path consists of the sibling nodes of each node that is on the path from the \(\mathtt{WOTS}^{\mathsf{C}}\) key used to the root. In Line 3 of Algorithm 12, \(\lfloor \mathtt{idx}/2^j \rfloor\) is the on path node, and \(\lfloor \mathtt{idx}/2^j \rfloor \oplus 1\) is the authentication path node. Line 4 computes the value of the authentication path node.

### 1.8.3 Computing an XMSS Public Key from a XMSS Signature

Verifying an XMSS signature from the \(i\)-th layer involves computing a public-key value from a message and an XMSS signature value. Verification succeeds if the correct public-key

<!-- PDF page 33 -->

**Algorithm 12:** \(\mathtt{Sign}_{\mathtt{XMSS}}(M, \mathbf{SK}.\mathtt{seed}, \mathtt{idx}, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS})\)

**Input:** \(n\)-byte message \(M\), secret seed \(\mathbf{SK}.\mathtt{seed}\), index \(\mathtt{idx}\), public seed \(\mathbf{PK}.\mathtt{seed}\), address ADRS \
**Output:** XMSS signature \(\sigma_{\mathtt{XMSS}}\) \
1 \(i \leftarrow \mathrm{ADRS}.\mathtt{getLayerAddress}()\) \
2 **for** \(j\) from 0 to \(h_i - 1\) **do** \
3 &emsp;\(k \leftarrow \lfloor \mathtt{idx}/2^j \rfloor \oplus 1\) \
4 &emsp;\(\mathtt{Auth}[j] \leftarrow \mathtt{xmssNode}(\mathbf{SK}.\mathtt{seed}, k, j, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS})\) \
5 \(\mathrm{ADRS}.\mathtt{setTypeAndClear}(\mathtt{OTS\_HASH})\) \
6 \(\mathrm{ADRS}.\mathtt{setKeyPairAddress}(\mathtt{idx})\) \
7 \(\sigma_{\mathtt{OTS}} \leftarrow \mathtt{Sign}_{\mathtt{OTS}}(M, \mathbf{SK}.\mathtt{seed}, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS})\) \
8 \(\sigma_{\mathtt{XMSS}} \leftarrow \sigma_{\mathtt{OTS}} \parallel \mathtt{Auth}\) \
9 **return** \(\sigma_{\mathtt{XMSS}}\)

value is computed, which is determined by using the computed public-key value along with other information to compute a candidate \(\mathbf{PK}.\mathtt{root}\) value and then comparing that value to the known value of \(\mathbf{PK}.\mathtt{root}\) from the `FlexTree` public key. This section describes \(\mathtt{pkFromSig}_{\mathtt{XMSS}}\) (Algorithm 13), a function that computes a candidate XMSS public key from an XMSS signature and corresponding message.

In addition to an \(n\)-bytemessage \(M\) and an \((n^{\mathtt{OTS}}_{\mathtt{ctr}} + (\mathtt{len} + h_i) \cdot n)\)-byte signature \(\mathbf{SIG}_{\mathtt{XMSS}}\), \(\mathtt{pkFromSig}_{\mathtt{XMSS}}\) takes \(\mathbf{PK}.\mathtt{seed}\) from the `FlexTree` public key, an address, and an index as input. The address ADRS must be set to the layer address and tree address of the XMSS key that was used to sign the message, and the index `idx` must be the index of the \(\mathtt{WOTS}^{\mathsf{C}}\) key within the XMSS tree that was used to sign the message. Algorithm 13 begins by computing the \(\mathtt{WOTS}^{\mathsf{C}}\) public key in Lines 1 through 5. The root is then computed in Lines 6 through 17. Starting with the leaf node (i.e., the \(\mathtt{WOTS}^{\mathsf{C}}\) public key), a node at each level of the tree is computed by hashing together the node computed in the previous iteration with the corresponding authentication path node. In Lines 13 and 16, \(\mathbf{AUTH}\) is interpreted as an array of \(h_i\) \(n\)-byte strings.

<!-- PDF page 34 -->

**Algorithm 13:** \(\mathtt{pkFromSig}_{\mathtt{XMSS}}(\mathtt{idx}, \mathbf{SIG}_{\mathtt{XMSS}}, M, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS})\)

**Input:** Index \(\mathtt{idxLeaf}\), XMSS signature \(\mathbf{SIG}_{\mathtt{XMSS}}\), \(n\)-byte message \(M\), public seed \(\mathbf{PK}.\mathtt{seed}\), and address ADRS \
**Output:** \(n\)-byte root value of an XMSS tree \
1 \(\mathrm{ADRS}.\mathtt{setTypeAndClear}(\mathtt{OTS\_HASH})\) \
2 \(\mathrm{ADRS}.\mathtt{setKeyPairAddress}(\mathtt{idx})\) \
3 \(\mathbf{SIG} \leftarrow \mathbf{SIG}_{\mathtt{XMSS}}.\mathtt{getSig}_{\mathtt{OTS}}()\) \
4 \(\mathbf{AUTH} \leftarrow \mathbf{SIG}.\mathtt{getAuth}_{\mathtt{XMSS}}()\) \
5 \(node[0] \leftarrow \mathtt{pkFromSig}_{\mathtt{OTS}}(\mathbf{SIG}, M, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS})\) \
6 \(\mathrm{ADRS}.\mathtt{setTypeAndClear}(\mathtt{XMSS\_TREE})\) \
7 \(\mathrm{ADRS}.\mathtt{setTreeIndex}(\mathtt{idx})\) \
8 \(i \leftarrow \mathrm{ADRS}.\mathtt{getLayerAddress}()\) \
9 **for** \(k\) from 0 to \(h_i - 1\) **do** \
10 &emsp;\(\mathrm{ADRS}.\mathtt{setTreeHeight}(k + 1)\) \
11 &emsp;**if** \(\lfloor \mathtt{idx}/2^k \rfloor\) is even **then** \
12 &emsp;&emsp;\(\mathrm{ADRS}.\mathtt{setTreeIndex}(\mathrm{ADRS}.\mathtt{getTreeIndex}()/2)\) \
13 &emsp;&emsp;\(node[1] \leftarrow \mathbf{H}(\mathbf{PK}.\mathtt{seed}, \mathrm{ADRS}, node[0] \parallel \mathbf{AUTH}[k])\) \
14 &emsp;**else** \
15 &emsp;&emsp;\(\mathrm{ADRS}.\mathtt{setTreeIndex}((\mathrm{ADRS}.\mathtt{getTreeIndex}() - 1)/2)\) \
16 &emsp;&emsp;\(node[1] \leftarrow \mathbf{H}(\mathbf{PK}.\mathtt{seed}, \mathrm{ADRS}, \mathbf{AUTH}[k]) \parallel node[0]\) \
17 &emsp;\(node[0] \leftarrow node[1]\) \
18 **return** \(node[0]\)

<!-- PDF page 35 -->

## 1.9 The `FlexTree` Hypertree Signature

As described in Section 1.4, a `FlexTree` hypertree is a tree of XMSS trees. The XMSS keys at the lowest layer are used to sign PORS public keys, and the XMSS keys at every other layer are used to sign the XMSS public keys at the layer below. The top layer (layer \(d - 1\)) is a single XMSS tree, and the public key of this XMSS key pair (i.e., the root of the Merkle tree) is the public key of the hypertree (\(\mathbf{PK}.\mathtt{root}\)). The lowest layer has \(2^{h-h_0}\) XMSS trees, providing \(2^h\) \(\mathtt{WOTS}^{\mathsf{C}}\) keys to sign PORS keys.

### 1.9.1 Hypertree Signature Generation

A `FlexTree` hypertree signature is \(d \cdot n^{\mathtt{OTS}}_{\mathtt{ctr}} + (d \cdot \mathtt{len} + h) \cdot n\) bytes in length and consists of a sequence of \(d\) XMSS signatures, starting with a signature generated using an XMSS key at the lowest layer and ending with a signature generated using the XMSS key at the top layer (see Figure 1.14).

In addition to the \(n\)-byte message \(M\), the \(\mathtt{sign}_{\mathtt{HT}}\) function given by Algorithm 14 takes as input \(\mathbf{SK}.\mathtt{seed}\) and \(\mathbf{PK}.\mathtt{seed}\) from the `FlexTree` private key, the index `idxTree` of the XMSS tree at the lowest layer that will sign the message, and the index `idxLeaf` of the \(\mathtt{WOTS}^{\mathsf{C}}\) key within the XMSS tree that will sign the message .

**Figure 1.14:** Hypertree signature data format

> **[Figure description]** A vertical stack of four boxes, top to bottom:
>
> 1. \(\mathbf{SIG}_{\mathtt{XMSS}}\) for layer 0 \((4 + (h_0 + \mathtt{len}) \cdot n\) bytes)
> 2. \(\mathbf{SIG}_{\mathtt{XMSS}}\) for layer 1 \((4 + (h_1 + \mathtt{len}) \cdot n\) bytes)
> 3. \(\cdots\ \cdots\)
> 4. \(\mathbf{SIG}_{\mathtt{XMSS}}\) for layer \(d - 1\) \((4 + (h_{d-1} + \mathtt{len}) \cdot n\) bytes)

Algorithm 14 begins in Lines 1 through 3 by signing \(M\) with the specified XMSS key using the \(\mathtt{WOTS}^{\mathsf{C}}\) key within that XMSS key specified by `idxLeaf`. The XMSS public key is obtained (Line 5 or 14) for each successive layer and signed by the appropriate key at the next higher level (Lines 7 through 11).

### 1.9.2 Hypertree Signature Verification

Hypertree signature verification works by making \(d\) calls to \(\mathtt{pkFromSig}_{\mathtt{XMSS}}\) (Algorithm 13) and comparing the result to the public key of the hypertree.

In addition to the \(n\)-byte message \(M\) and the \((d \cdot n^{\mathtt{OTS}}_{\mathtt{ctr}} + (d \cdot \mathtt{len} + h) \cdot n)\)-byte signature \(\mathbf{SIG}_{\mathtt{HT}}\), \(\mathtt{verify}_{\mathtt{HT}}\) (Algorithm 15) takes as input \(\mathbf{PK}.\mathtt{seed}\) and \(\mathbf{PK}.\mathtt{root}\) from the `FlexTree` public key, the index `idxTree` of the XMSS tree at the lowest layer that signed the message, and the index `idxLeaf` of the \(\mathtt{WOTS}^{\mathsf{C}}\) key within the XMSS tree that signed the message.

At each layer, either the message \(M\) or the computed public key of the XMSS key at the lower layer is provided along with the appropriate XMSS signature to \(\mathtt{pkFromSig}_{\mathtt{XMSS}}\) in order to obtain the layer's computed XMSS public key. If the computed XMSS public key of the top layer tree is the same as the known hypertree public key, \(\mathbf{PK}.\mathtt{root}\), then verification succeeds.

<!-- PDF page 36 -->

**Algorithm 14:** \(\mathtt{sign}_{\mathtt{HT}}(M, \mathbf{SK}.\mathtt{seed}, \mathbf{PK}.\mathtt{seed}, \mathtt{idxTree}, \mathtt{idxLeaf})\)

**Input:** Message \(M \in \mathbb{F}_2^n\), private seed \(\mathbf{SK}.\mathtt{seed}\), public seed \(\mathbf{PK}.\mathtt{seed}\), XMSS tree index \(\mathtt{idxTree}\), leaf index \(\mathtt{idxLeaf}\) \
**Output:** Hypertree signature \(\sigma_{\mathtt{HT}}\) \
1 \(\mathrm{ADRS} \leftarrow \mathtt{toByte}(0, 32)\) \
2 \(\mathrm{ADRS}.\mathtt{setTreeAddress}(\mathtt{idxTree})\) \
3 \(\sigma_{\mathtt{XMSS}} \leftarrow \mathtt{Sign}_{\mathtt{XMSS}}(M, \mathbf{SK}.\mathtt{seed}, \mathtt{idxLeaf}, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS})\) \
4 \(\sigma_{\mathtt{HT}} \leftarrow \sigma_{\mathtt{XMSS}}\) \
5 \(root \leftarrow \mathtt{pkFromSig}_{\mathtt{XMSS}}(\mathtt{idxLeaf}, \sigma_{\mathtt{XMSS}}, M, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS})\) \
6 **for** \(j\) from 1 to \(d - 1\) **do** \
7 &emsp;\(\mathtt{idxLeaf} \leftarrow \mathtt{idxTree} \bmod 2^{h_j}\) \
8 &emsp;\(\mathtt{idxTree} \leftarrow \mathtt{idxTree} \gg h_j\) \
9 &emsp;\(\mathrm{ADRS}.\mathtt{setLayerAddress}(j)\) \
10 &emsp;\(\mathrm{ADRS}.\mathtt{setTreeAddress}(\mathtt{idxTree})\) \
11 &emsp;\(\sigma_{\mathtt{XMSS}} \leftarrow \mathtt{Sign}_{\mathtt{XMSS}}(root, \mathbf{SK}.\mathtt{seed}, \mathtt{idxLeaf}, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS})\) \
12 &emsp;\(\sigma_{\mathtt{HT}} \leftarrow \sigma_{\mathtt{HT}} \parallel \sigma_{\mathtt{XMSS}}\) \
13 &emsp;**if** \(j < d - 1\) **then** \
14 &emsp;&emsp;\(root \leftarrow \mathtt{pkFromSig}_{\mathtt{XMSS}}(\mathtt{idxLeaf}, \sigma_{\mathtt{XMSS}}, root, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS})\) \
15 **return** \(\sigma_{\mathtt{HT}}\)

## 1.10 The `PORS+FP` Few-time Signature

`PORS+FP` [4] is a few-time signature scheme that is used to sign the digests of the actual messages. Unlike one-time signatures, for which security is no longer guaranteed if a key is used more than once, the security of a `PORS+FP` key degrades gradually as the number of signatures increases. `PORS+FP` uses four parameters: \(t\), \(k\), \(m_{\mathtt{MAX}}\), and \(n^{\mathtt{FTS}}_{\mathtt{ctr}}\). A `PORS+FP` private key consists of a set of \(t\) \(n\)-byte strings, all of which are pseudorandomly generated from the secret seed \(\mathbf{SK}.\mathtt{seed}\). The set of secret values is formed into a Merkle tree called `PORS` tree, and the root of the tree is the `PORS+FP` public key. As shown in Figure 1.15, a `PORS+FP` signature on an \(n\)-byte message digest consists of an \(n^{\mathtt{FTS}}_{\mathtt{ctr}}\)-byte counter, \(k\) elements from the `PORS+FP` private key, along with \(m_{\mathtt{MAX}}\) authentication nodes for the private key elements. Note that when the number \(m'\) of the authentication nodes returned by the `octopus` algorithm is less than \(m_{\mathtt{MAX}}\), we pad the signature with \((m_{\mathtt{MAX}} - m') \cdot n\) zero bytes.

### 1.10.1 Generating `PORS+FP` Secret Values

The \(\mathtt{skGen}_{\mathtt{PORS}}\) function (Algorithm 16) generates the \(t\) \(n\)-byte strings of the `PORS+FP` private key. The function takes \(\mathbf{SK}.\mathtt{seed}\) and \(\mathbf{PK}.\mathtt{seed}\) from the `FlexTree` private key, an address, and an index as input. The type in the address ADRS must be set to `PORS_PRF`, and the tree address and key pair address must be set to the index of the \(\mathtt{WOTS}^{\mathsf{C}}\) key within the XMSS tree that signs the `PORS+FP` key. The layer address must be set to zero. The index \(j\) is the index of the `PORS+FP` secret value.

<!-- PDF page 37 -->

**Algorithm 15:** \(\mathtt{verify}_{\mathtt{HT}}(M, \mathbf{SIG}_{\mathtt{HT}}, \mathbf{PK}.\mathtt{seed}, \mathtt{idxTree}, \mathtt{idxLeaf}, \mathbf{PK}.\mathtt{root})\)

**Input:** Message \(M \in \mathbb{F}_2^n\), signature \(\mathbf{SIG}_{\mathtt{HT}}\), public seed \(\mathbf{PK}.\mathtt{seed}\), XMSS tree index \(\mathtt{idxTree}\), leaf index \(\mathtt{idxLeaf}\), public key \(\mathbf{PK}.\mathtt{root}\) \
**Output:** Boolean \
1 \(\mathrm{ADRS} \leftarrow \mathtt{toByte}(0, 32)\) \
2 \(\mathrm{ADRS}.\mathtt{setTreeAddress}(\mathtt{idxTree})\) \
3 \(\mathbf{SIG}_{\mathtt{tmp}} \leftarrow \mathbf{SIG}_{\mathtt{HT}}.\mathtt{getXMSSSignature}(0)\) \
4 \(ctr_{\mathtt{OTS}} \leftarrow \mathbf{SIG}_{\mathtt{tmp}}.\mathtt{getCounter}_{\mathtt{OTS}}()\) \
5 **if** \(ctr_{\mathtt{OTS}}\) is valid **then** \
6 &emsp;\(node \leftarrow \mathtt{pkFromSig}_{\mathtt{XMSS}}(\mathtt{idxLeaf}, \mathbf{SIG}_{\mathtt{tmp}}, M, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS})\) \
7 &emsp;**for** \(j\) from 1 to \(d - 1\) **do** \
8 &emsp;&emsp;\(\mathtt{idxLeaf} \leftarrow \mathtt{idxTree} \bmod 2^{h_j}\) \
9 &emsp;&emsp;\(\mathtt{idxTree} \leftarrow \mathtt{idxTree} \gg h_j\) \
10 &emsp;&emsp;\(\mathrm{ADRS}.\mathtt{setLayerAddress}(j)\) \
11 &emsp;&emsp;\(\mathrm{ADRS}.\mathtt{setTreeAddress}(\mathtt{idxTree})\) \
12 &emsp;&emsp;\(ctr_{\mathtt{OTS}} \leftarrow \mathbf{SIG}_{\mathtt{tmp}}.\mathtt{getCounter}_{\mathtt{OTS}}()\) \
13 &emsp;&emsp;**if** \(ctr_{\mathtt{OTS}}\) is valid **then** \
14 &emsp;&emsp;&emsp;\(\mathbf{SIG}_{\mathtt{tmp}} \leftarrow \mathbf{SIG}_{\mathtt{HT}}.\mathtt{getXMSSSignature}(j)\) \
15 &emsp;&emsp;&emsp;\(node \leftarrow \mathtt{pkFromSig}_{\mathtt{XMSS}}(\mathtt{idxLeaf}, \mathbf{SIG}_{\mathtt{tmp}}, node, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS})\) \
16 &emsp;&emsp;**else** \
17 &emsp;&emsp;&emsp;**return** false \
18 &emsp;**if** \(node = \mathbf{PK}.\mathtt{root}\) **then** \
19 &emsp;&emsp;**return** true \
20 &emsp;**else** \
21 &emsp;&emsp;**return** false \
22 **else** \
23 &emsp;**return** false

**Figure 1.15:** `PORS+FP` signature data format

> **[Figure description]** A vertical stack of seven boxes, top to bottom:
>
> 1. Counter \(\mathtt{ctr}\) \((n^{\mathtt{FTS}}_{\mathtt{ctr}}\) bytes)
> 2. Private key element 0 \((n\) bytes)
> 3. \(\cdots\ \cdots\)
> 4. Private key element \(k - 1\) \((n\) bytes)
> 5. Authentication node 0 \((n\) bytes)
> 6. \(\cdots\ \cdots\)
> 7. Authentication node \(m_{\mathtt{MAX}} - 1\) \((n\) bytes)

### 1.10.2 Computing the Nodes of a `PORS` Tree

The \(\mathtt{node}_{\mathtt{PORS}}\) function (Algorithm 17) computes the nodes of a `PORS` tree. It is the same as `xmssNode`, except that the leaf nodes are the hashes of the `PORS+FP` secret values instead

<!-- PDF page 38 -->

**Algorithm 16:** \(\mathtt{skGen}_{\mathtt{PORS}}(\mathbf{SK}.\mathtt{seed}, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS}, j)\)

**Input:** Secret seed \(\mathbf{SK}.\mathtt{seed}\), public seed \(\mathbf{PK}.\mathtt{seed}\), address ADRS, and an index \(j\) \
**Output:** The \(j\)th \(n\)-byte secret element of the secret key of `PORS+FP` \
1 \(\mathtt{skADRS} \leftarrow \mathrm{ADRS}\) \
2 \(\mathtt{skADRS}.\mathtt{setTypeAndClear}(\mathtt{PORS\_PRF})\) \
3 \(\mathtt{skADRS}.\mathtt{setKeyPairAddress}(\mathrm{ADRS}.\mathtt{getKeyPairAddress}())\) \
4 \(\mathtt{skADRS}.\mathtt{setTreeIndex}(j)\) \
5 **return** \(\mathbf{PRF}(\mathbf{PK}.\mathtt{seed}, \mathbf{SK}.\mathtt{seed}, \mathtt{skADRS})\)

of \(\mathtt{WOTS}^{\mathsf{C}}\) public keys. The \(\mathtt{node}_{\mathtt{PORS}}\) function takes as input \(\mathbf{SK}.\mathtt{seed}\) and \(\mathbf{PK}.\mathtt{seed}\) from the `FlexTree` private key, a target node index \(i\) (the index of the node being computed), a target node height \(z\) (the height within the `PORS` tree of the node being computed), and an address. The address ADRS must have the layer address set to zero (since the XMSS tree that signs a `PORS+FP` key is always at layer 0), the tree address set to the XMSS tree that signs the `PORS+FP` key, the type set to `FTS_TREE`, and the key pair address set to the index of the \(\mathtt{WOTS}^{\mathsf{C}}\) key within the XMSS tree that signs the `PORS+FP` key. The target node height and index must satisfy \(z \le h_{\mathtt{PORS}}\), \(i < 2s\) for \(z = 0\) and \(i < 2^{h_{\mathtt{PORS}} - z}\) for \(z > 0\).

Each node in the `PORS` tree is the root of a subtree, and Algorithm 17 computes the root of a subtree recursively. If the subtree consists of a single leaf node, then the function simply returns a hash of the node's private \(n\)-byte string (Lines 2 through 11). Otherwise, the function computes the roots of the left subtree (Line 13) and right subtree (Line 14) and hashes them together (Line 17).

### 1.10.3 Generating a `PORS+FP` Signature

The \(\mathtt{sign}_{\mathtt{FTS}}\) function (Algorithm 19) signs an \(n\)-byte message digest \(\mathsf{md}\). In addition to the message digest, \(\mathtt{sign}_{\mathtt{FTS}}\) takes \(\mathbf{SK}.\mathtt{seed}\) and \(\mathbf{PK}.\mathtt{seed}\) from the `FlexTree` private key and an address as input. The address ADRS must have the layer address set to zero (since the XMSS tree that signs a `PORS+FP` key is always at layer 0), the tree address set to the XMSS tree that signs the `PORS+FP` key, the type set to `FTS_TREE`, and the key pair address set to the index of the \(\mathtt{WOTS}^{\mathsf{C}}\) key within the XMSS tree that signs the `PORS+FP` key.

The \(\mathtt{sign}_{\mathtt{PORS}}\) function relies on `octopus` (Algorithm 18), which computes the indices of the minimal set of authentication nodes for \(k\) leaves of a `PORS` tree.

The \(\mathtt{sign}_{\mathtt{PORS}}\) function repeatedly hashes the message digest \(\mathsf{md}\) with a counter and encodes the result as an element \(\mathcal{I} \in \binom{[t]}{k}\) until the size of the authentication set returned by the `octopus` algorithm for the `PORS` tree leaves indexed by \(\mathcal{I}\) is not greater than \(m_{\mathtt{MAX}}\). Each of the integers in \(\mathcal{I}\) is used to select a secret value from the \(t\) secret values of `PORS+FP` (Line 9 and Line 10 of Algorithm 19). For the \(k\) secret values selected, the authentication nodes are computed and added to the signature (Lines 11 through 12 of Algorithm 19).

### 1.10.4 Computing a `PORS+FP` Public Key from a Signature

Verifying a `PORS+FP` signature involves computing a public-key value from a message digest and a `PORS+FP` signature value. Verification succeeds if the correct public-key value is computed, which is determined by verifying the hypertree signature on the computed public-key value using the `FlexTree` public key. This section describes \(\mathtt{pkFromSig}_{\mathtt{PORS}}\) (Algorithm 20),

<!-- PDF page 39 -->

**Algorithm 17:** \(\mathtt{node}_{\mathtt{PORS}}(\mathbf{SK}.\mathtt{seed}, i, z, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS})\)

**Input:** Secret \(\mathbf{SK}.\mathtt{seed}\)， target node index \(i\), target node height \(z\), public seed \(\mathbf{PK}.\mathtt{seed}\), address ADRS \
**Output:** An \(n\)-byte `PORS` tree node \
1 **ASSERT** \(\mathrm{ADRS}.\mathtt{addrType} = \mathtt{FTS\_TREE}\) \
2 **if** \(z = 0\) **then** \
3 &emsp;\(sk \leftarrow \mathtt{skGen}_{\mathtt{PORS}}(\mathbf{SK}.\mathtt{seed}, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS}, i)\) \
4 &emsp;\(\mathrm{ADRS}.\mathtt{setTreeHeight}(0)\) \
5 &emsp;\(\mathrm{ADRS}.\mathtt{setTreeIndex}(i)\) \
6 &emsp;\(node \leftarrow \mathbf{F}(\mathbf{PK}.\mathtt{seed}, \mathrm{ADRS}, sk)\) \
7 **else if** \(z = 1\) and \(i > s - 1\) **then** \
8 &emsp;\(sk \leftarrow \mathtt{skGen}_{\mathtt{PORS}}(\mathbf{SK}.\mathtt{seed}, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS}, i + s)\) \
9 &emsp;\(\mathrm{ADRS}.\mathtt{setTreeHeight}(0)\) \
10 &emsp;\(\mathrm{ADRS}.\mathtt{setTreeIndex}(i)\) \
11 &emsp;\(node \leftarrow \mathbf{F}(\mathbf{PK}.\mathtt{seed}, \mathrm{ADRS}, sk)\) \
12 **else** \
13 &emsp;\(lnode \leftarrow \mathtt{node}_{\mathtt{PORS}}(\mathbf{SK}.\mathtt{seed}, 2i, z - 1, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS})\) \
14 &emsp;\(rnode \leftarrow \mathtt{node}_{\mathtt{PORS}}(\mathbf{SK}.\mathtt{seed}, 2i + 1, z - 1, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS})\) \
15 &emsp;\(\mathrm{ADRS}.\mathtt{setTreeHeight}(z)\) \
16 &emsp;\(\mathrm{ADRS}.\mathtt{setTreeIndex}(i)\) \
17 &emsp;\(node \leftarrow \mathbf{H}(\mathbf{PK}.\mathtt{seed}, \mathrm{ADRS}, lnode \parallel rnode)\) \
18 **return** \(node\)

**Algorithm 18:** \(\mathtt{octopus}(\mathcal{I})\)

**Input:** The index set \(\mathcal{I} \subseteq \{0, \cdots, t - 1\}\) with \(\lvert \mathcal{I} \rvert = k\) \
**Output:** The node set \(\mathbb{A}\), where the \(j\)-th node \(\mathfrak{n}\) with height \(i\) is represented as a pair \((i, j)\), and the height \(i\) can be accessed as \(\mathfrak{n}.\mathtt{height}\) and \(j\) can be accessed as \(\mathfrak{n}.\mathtt{idx}\) \
1 \(\mathbb{I} \leftarrow \{i \in \mathcal{I} : i < 2s\}\) \
2 \(\mathbb{P} \leftarrow \{i - s : i \in \mathcal{I},\ i \ge 2s\}\) \
3 \(\mathbb{A} \leftarrow \emptyset\) \
4 **for** \(i\) from 0 to \(h_{\mathtt{PORS}} - 1\) **do** \
5 &emsp;**for** \(j \in \mathbb{I}\) **do** \
6 &emsp;&emsp;\(\mathbb{P} \leftarrow \mathbb{P} \cup \{\mathsf{par}(j)\}\) \
7 &emsp;&emsp;**if** \(\mathsf{sib}(j) \notin \mathbb{I}\) **then** \
8 &emsp;&emsp;&emsp;\(\mathbb{A} \leftarrow \mathbb{A} \cup \{(i, \mathsf{sib}(j))\}\) \
9 &emsp;\(\mathbb{I} \leftarrow \mathbb{P}\) \
10 &emsp;\(\mathbb{P} \leftarrow \emptyset\) \
11 **return** \(\mathbb{A}\)

a function that computes a candidate `PORS+FP` public key from a `PORS+FP` signature and corresponding message digest.

<!-- PDF page 40 -->

**Algorithm 19:** \(\mathtt{sign}_{\mathtt{FTS}}(\mathsf{md}, \mathbf{SK}.\mathtt{seed}, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS}, \mathbf{R})\)

**Input:** \(n\)-byte \(\mathsf{md}\), secret seed \(\mathbf{SK}.\mathtt{seed}\), public seed \(\mathbf{PK}.\mathtt{seed}\), and address \(\mathrm{ADRS}\) \
**Output:** The `PORS+FP` Signature of \(\mathsf{md}\) \
1: \(\mathtt{ctr} \leftarrow -1\) \
2: \(\sigma_{\mathtt{PORS}} \leftarrow \emptyset\) \
3: **repeat** \
4: &emsp;\(\mathtt{ctr} \leftarrow \mathtt{ctr} + 1\) \
5: &emsp;\(\mathcal{I} \leftarrow \rho^{\binom{[t]}{k}} \left(\mathbf{H}_{\mathtt{PORS}}(\mathbf{R}, \mathtt{ctr}, \mathsf{md}) \bmod \binom{t}{k}\right)\) \
6: &emsp;\(\mathbb{A} \leftarrow \mathtt{octopus}(\mathcal{I})\) \
7: **until** \(\lvert\mathbb{A}\rvert \le m_{\mathtt{MAX}}\) ; \
8: \(\sigma_{\mathtt{PORS}} \leftarrow \sigma_{\mathtt{PORS}} \parallel \mathtt{ctr}\) \
9: **for** \(i \in \mathcal{I}\) **do** \
10: &emsp;\(\sigma_{\mathtt{PORS}} \leftarrow \sigma_{\mathtt{PORS}} \parallel \mathtt{skGen}_{\mathtt{PORS}}(\mathbf{SK}.\mathtt{seed}, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS}, i)\) \
11: **for** \(i\) from 0 to \(\lvert\mathbb{A}\rvert - 1\) **do** \
12: &emsp;\(\sigma_{\mathtt{PORS}} \leftarrow \sigma_{\mathtt{PORS}} \parallel \mathtt{node}_{\mathtt{PORS}}(\mathbf{SK}.\mathtt{seed}, \mathbb{A}[i].\mathtt{idx}, \mathbb{A}[i].\mathtt{height}, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS})\) \
13: **return** \(\sigma_{\mathtt{PORS}}\)

In addition to an \(n\)-byte message digest \(\mathsf{md}\) and an \((n^{\mathtt{FTS}}_{\mathtt{ctr}} + k \cdot n + m_{\mathtt{MAX}} \cdot n)\)-byte `PORS+FP` signature \(\mathbf{SIG}_{\mathtt{PORS}}\), \(\mathtt{pkFromSig}_{\mathtt{PORS}}\) takes \(\mathbf{PK}.\mathtt{seed}\) from the `FlexTree` public key and an address as input. The \(\mathtt{pkFromSig}_{\mathtt{PORS}}\) function begins by extracting the counter \(\mathtt{ctr}\) and \(\sigma'_{\mathtt{PORS}}\), the concatenation of \(k\) \(n\)-byte element and their authentication nodes. Then \(\mathtt{pkFromSig}_{\mathtt{PORS}}\) calls the function `computeRoot` given by Algorithm 21 to compute the root of the corresponding `PORS` tree, which is the public key. In Algorithm 21 the sets \(\mathsf{Current}\) and \(\mathsf{Parentss}\) maintain some nodes in a specific level of a `PORS` tree, where a node is represented as a tuple \(\mathfrak{n} = (i, v)\), and \(i\) can be accessed as \(\mathfrak{n}\).`idx` denoting the index of the node within the specific level and \(v\) can be accessed as \(\mathfrak{n}\).`val` denoting the value of the node.

**Algorithm 20:** \(\mathtt{pkFromSig}_{\mathtt{PORS}}(\mathbf{SIG}_{\mathtt{PORS}}, \mathsf{md}, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS}, \mathbf{R})\)

**Input:** `PORS` signature \(\sigma_{\mathtt{PORS}}\), \(n\)-byte \(\mathsf{md}\), public seed \(\mathbf{PK}.\mathtt{seed}\), and address \(\mathrm{ADRS}\) \
**Output:** `PORS` public key \(pk_{\mathtt{PORS}}\) \
1: \(\mathtt{ctr}, \sigma'_{\mathtt{PORS}} \xleftarrow{parse} \sigma_{\mathtt{PORS}}\) \
2: \(\mathcal{I} \leftarrow \rho^{\binom{[t]}{k}} \left(\mathbf{H}_{\mathtt{PORS}}(\mathbf{R}, \mathtt{ctr}, \mathsf{md}) \bmod \binom{t}{k}\right)\) \
3: \(root \leftarrow \mathtt{computeRoot}(\sigma'_{\mathtt{PORS}}, \mathcal{I}, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS})\) \
4: **return** \(root\)

### 1.11 The FlexTree Signature Scheme

FlexTree uses the hypertree and the `PORS+FP` keys to create a stateless hash-based signature scheme. The `FlexTree` private key contains a secret seed value and a secret PRF key. The public key consists of a key identifier \(\mathbf{PK}.\mathtt{seed}\) and the root of the hypertree. A signature is created by hashing the message, using part of the message digest to select a `PORS+FP` key,

<!-- PDF page 41 -->

**Algorithm 21:** \(\mathtt{computeRoot}(\sigma'_{\mathtt{PORS}}, \mathcal{I}, \mathrm{PK.seed}, \mathrm{ADRS})\)

**Input:** The remaining part \(\sigma'_{\mathtt{PORS}}\) of a `PORS` signature after removing ctr, the set \(\mathcal{I}\) of selected `PORS` leaves (a \(k\)-element subset of \(\{0, \cdots, t - 1\}\)), public seed \(\mathbf{PK}.\mathtt{seed}\), and address \(\mathrm{ADRS}\). \
**Output:** The root of the `PORS` tree. \
1: \(s \leftarrow t - 2^{h_{\mathtt{PORS}} - 1}\) \
2: \(\mathcal{I}^{(0)} \leftarrow \{i \in \mathcal{I} : i < 2s\}\) \
3: \(\mathcal{I}^{(1)} \leftarrow \{i : i - s \in \mathcal{I}, i \ge 2s\}\) \
4: \(\{sk_i\}_{i \in \mathcal{I}}, \mathcal{A} \xleftarrow{\text{parse}} \sigma'_{\mathtt{PORS}}\) \
5: \(\mathsf{Current} \leftarrow \emptyset\) \
6: \(\mathsf{Parents} \leftarrow \emptyset\) \
7: **for** \(i \in \mathcal{I}^{(0)}\) **do** \
8: &emsp;\(\mathrm{ADRS}.\mathtt{setTreeHeight}(0)\) \
9: &emsp;\(\mathrm{ADRS}.\mathtt{setTreeIndex}(i)\) \
10: &emsp;\(\mathsf{Current} \leftarrow \mathsf{Current} \cup \{(i, \mathbf{F}(\mathrm{PK.seed}, \mathrm{ADRS}, sk_i))\}\) \
11: \(j^{\dagger} \leftarrow 0\) ; &emsp;&emsp;&emsp;&emsp;&emsp;// \(j^{\dagger}\) keeps track of the current position in \(\mathcal{A}\) \
12: **for** \(z\) from 0 to \(h_{\mathtt{PORS}} - 1\) **do** \
13: &emsp;\(j \leftarrow 0\) \
14: &emsp;**while** \(j < \lvert\mathsf{Current}\rvert\) **do** \
15: &emsp;&emsp;**if** \(j + 1 < \lvert\mathsf{Current}\rvert\) and \(\mathsf{Current}[j + 1].\mathtt{idx} \oplus \mathsf{Current}[j].\mathtt{idx} = 1\) **then** \
16: &emsp;&emsp;&emsp;\(temp \leftarrow \mathsf{Current}[j].\mathtt{val} \parallel \mathsf{Current}[j + 1].\mathtt{val}\) \
17: &emsp;&emsp;&emsp;\(j \leftarrow j + 2\) \
18: &emsp;&emsp;**else** \
19: &emsp;&emsp;&emsp;**if** \(\mathsf{Current}[j].\mathtt{idx} \wedge 1 = 0\) **then** \
20: &emsp;&emsp;&emsp;&emsp;\(temp \leftarrow \mathsf{Current}[j].\mathtt{val} \parallel \mathcal{A}[j^{\dagger}]\) \
21: &emsp;&emsp;&emsp;**else** \
22: &emsp;&emsp;&emsp;&emsp;\(temp \leftarrow \mathcal{A}[j^{\dagger}] \parallel \mathsf{Current}[j].\mathtt{val}\) \
23: &emsp;&emsp;&emsp;\(j^{\dagger} \leftarrow j^{\dagger} + 1\) \
24: &emsp;&emsp;&emsp;\(j \leftarrow j + 1\) \
25: &emsp;&emsp;\(\mathrm{ADRS}.\mathtt{setTreeHeight}(z + 1)\) \
26: &emsp;&emsp;\(\mathrm{ADRS}.\mathtt{setTreeIndex}(\mathsf{Current}[j].\mathtt{idx} \gg 1)\) \
27: &emsp;&emsp;\(\mathsf{Parents} \leftarrow \mathsf{Parents} \cup \{(\mathsf{Current}[j].\mathtt{idx} \gg 1, \mathbf{H}(\mathbf{PK}.\mathtt{seed}, \mathrm{ADRS}, temp))\}\) \
28: &emsp;**if** \(z = 0\) **then** \
29: &emsp;&emsp;\(\mathsf{Current} \leftarrow \mathsf{Parents}\) \
30: &emsp;&emsp;**for** \(i \in \mathcal{I}^{(1)}\) **do** \
31: &emsp;&emsp;&emsp;\(\mathrm{ADRS}.\mathtt{setTreeHeight}(0)\) \
32: &emsp;&emsp;&emsp;\(\mathrm{ADRS}.\mathtt{setTreeIndex}(i)\) \
33: &emsp;&emsp;&emsp;\(\mathsf{Current} \leftarrow \mathsf{Current} \cup \{(i, \mathbf{F}(\mathbf{PK}.\mathtt{seed}, \mathrm{ADRS}, sk_{i+s}))\}\) \
34: **return** \(\mathsf{Current}[0].\mathtt{val}\)

signing other bits from the message digest with the `PORS+FP` key, and generating a hypertree signature for the `PORS+FP` key. The parameters for `FlexTree` are those specified previously for \(\mathtt{WOTS}^{\mathtt{C}}\), `XMSS`, the `FlexTree` hypertree, and `PORS+FP`. `FlexTree` uses one additional

<!-- PDF page 42 -->

parameter \(m\), which is the length in bytes of the message digest. It is computed as

\[
m = \left\lceil \frac{h - h_0}{8} \right\rceil + \left\lceil \frac{h_0}{8} \right\rceil + n.
\]

`FlexTree` uses \(h\) bits of the message digest to select a `PORS+FP` key: \(h - h_0\) bits to select an `XMSS` tree at the lowest layer and \(h_0\) bits to select a \(\mathtt{WOTS}^{\mathtt{C}}\) key and corresponding `PORS+FP` key from that tree. \(n\) bytes of the digest are signed by the selected `PORS+FP` key. While only \(h + 8n\) bits of the message digest are used, implementation is simplified by extracting the necessary bits from a slightly larger digest. This section describes the functions for `FlexTree` key generation, signature generation, and signature verification. In the functions in this section, where randomness is required, the random values are provided as inputs to the functions.

#### 1.11.1 FlexTree Key Generation

`FlexTree` public keys contain two elements. The first is an \(n\)-byte public seed \(\mathbf{PK}.\mathtt{seed}\), which is used in many hash function calls to provide domain separation between different `FlexTree` key pairs. The second value is the hypertree public key \(\mathbf{PK}.\mathtt{root}\) (i.e., the root of the top layer `XMSS` tree). \(\mathbf{PK}.\mathtt{seed}\) shall be generated by a random bit generator supporting at least \(8n\) bits of security strength. The `FlexTree` private key contains two random, secret \(n\)-byte values, including \(\mathbf{SK}.\mathtt{seed}\) and \(\mathbf{SK}.\mathtt{prf}\). \(\mathbf{SK}.\mathtt{seed}\) is used to generate all of the OTS and FTS key elements. \(\mathbf{SK}.\mathtt{prf}\) is used to generate a randomization value for the randomized hashing of the message in `FlexTree`. The private key also includes a copy of the public key. Both \(\mathbf{SK}.\mathtt{seed}\) and \(\mathbf{SK}.\mathtt{prf}\) shall be generated by a random bit generator supporting at least \(8n\) bits of security strength. Algorithm 22 generates a `FlexTree` key pair. Lines 1 through 3 compute the root of the top layer `XMSS` tree. Line 4 bundles the three inputs and the computed \(\mathbf{PK}.\mathtt{root}\) into the private and public keys.

**Algorithm 22:** \(\mathtt{keyGen}_{\mathtt{SLH}}(\mathbf{SK}.\mathtt{seed}, \mathbf{SK}.\mathtt{prf}, \mathbf{PK}.\mathtt{seed})\)

**Input:** Secret seed \(\mathbf{SK}.\mathtt{seed}\), PRF key \(\mathbf{SK}.\mathtt{prf}\), public seed \(\mathbf{PK}.\mathtt{seed}\) \
**Output:** `FlexTree` key pair \((\mathbf{SK}, \mathbf{PK})\) \
1: \(\mathrm{ADRS} \leftarrow \mathtt{toByte}(0, 32)\) \
2: \(\mathrm{ADRS}.\mathtt{setLayerAddress}(d - 1)\) \
3: \(\mathbf{PK}.\mathtt{root} \leftarrow \mathtt{xmssNode}(\mathbf{SK}.\mathtt{seed}, 0, h_{d-1}, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS})\) \
4: **return** \(((\mathbf{SK}.\mathtt{seed}, \mathbf{SK}.\mathtt{prf}, \mathbf{PK}.\mathtt{seed}, \mathbf{PK}.\mathtt{root}), (\mathbf{PK}.\mathtt{seed}, \mathbf{PK}.\mathtt{root}))\)

#### 1.11.2 FlexTree Signature Generation

A `FlexTree` signature consists of an \(n\)-byte randomization string, a `PORS+FP` signature, and a hypertree signature. Generating a `FlexTree` signature (Algorithm 23) begins by creating an \(m\)-byte message digest (Lines 2 through 4). A PRF is used to create a message randomizer (Line 3), and it is hashed along with the message to create the digest (Line 4). Bits are then extracted from the message digest to be signed by the `PORS+FP` key (Line 9), to select an `XMSS` tree (Lines 5 and 7), and to select a \(\mathtt{WOTS}^{\mathtt{C}}\) key and corresponding `PORS+FP` key within that `XMSS` tree (Lines 6 and 8). Next, the `PORS+FP` signature is computed (Lines 10 through

<!-- PDF page 43 -->

**Figure 1.16:** `FlexTree` signature data format

> **[Figure description]** A single box (bordered rectangle) of three stacked rows, top to bottom, each centered text:
>
> | Row | Field | Size |
> | --- | --- | --- |
> | 1 | \(\mathbf{R}\) | \(n\) bytes |
> | 2 | \(\mathbf{SIG}_{\mathtt{FTS}}\) | \(4 + k \cdot n + m_{\mathtt{MAX}} \cdot n\) bytes |
> | 3 | \(\mathbf{SIG}_{\mathtt{HT}}\) | \(4 \cdot d + (d \cdot \mathtt{len} + h) \cdot n\) bytes |

**Algorithm 23:** \(\mathtt{signInternal}_{\mathtt{SLH}}(\mathsf{msg}, \mathbf{SK}, \mathtt{addrnd})\)

**Input:** Message \(\mathsf{msg}\), secret key \(\mathbf{SK} = (\mathbf{SK}.\mathtt{seed}, \mathbf{SK}.\mathtt{prf}, \mathbf{PK}.\mathtt{seed}, \mathbf{PK}.\mathtt{root})\), and an \(n\)-byte random number \(\mathtt{addrnd}\) (optional) \
**Output:** `FlexTree` signature \(\sigma\) \
1: \(\mathrm{ADRS} \leftarrow \mathtt{toByte}(0, 32)\) \
2: \(\mathtt{optRand} \leftarrow \mathtt{addrnd}\) \
3: \(\mathbf{R} \leftarrow \mathbf{PRF}_{\mathtt{MSG}}(\mathbf{SK}.\mathtt{prf}, \mathtt{optRand}, \mathsf{msg})\) \
4: \(\mathtt{digest} \leftarrow \mathbf{H}_{\mathtt{MSG}}(\mathbf{R}, \mathbf{PK}.\mathtt{seed}, \mathbf{PK}.\mathtt{root}, \mathsf{msg})\) \
5: \(\mathtt{idxTree} \leftarrow \mathtt{digest}[0 : \lceil (h - h_0)/8 \rceil]\) \
6: \(\mathtt{idxLeaf} \leftarrow \mathtt{digest}[\lceil (h - h_0)/8 \rceil : \lceil (h - h_0)/8 \rceil + \lceil h_0/8 \rceil]\) \
7: \(\mathtt{idxTree} \leftarrow \mathtt{toInt}(\mathtt{idxTree}, \lceil (h - h_0)/8 \rceil) \bmod 2^{h - h_0}\) \
8: \(\mathtt{idxLeaf} \leftarrow \mathtt{toInt}(\mathtt{idxLeaf}, \lceil h_0/8 \rceil) \bmod 2^{h_0}\) \
9: \(\mathsf{md} \leftarrow \mathtt{digest}[\lceil (h - h_0)/8 \rceil + \lceil h_0/8 \rceil : \lceil (h - h_0)/8 \rceil + \lceil h_0/8 \rceil + n]\) \
10: \(\mathrm{ADRS}.\mathtt{setTreeAddress}(\mathtt{idxTree})\) \
11: \(\mathrm{ADRS}.\mathtt{setTypeAndClear}(\mathtt{FTS\_TREE})\) \
12: \(\mathrm{ADRS}.\mathtt{setKeyPairAddress}(\mathtt{idxLeaf})\) \
13: \(\sigma_{\mathtt{PORS}} \leftarrow \mathtt{sign}_{\mathtt{PORS}}(\mathsf{md}, \mathbf{SK}.\mathtt{seed}, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS}, \mathbf{R})\) \
14: \(pk_{\mathtt{PORS}} \leftarrow \mathtt{pkFromSig}_{\mathtt{PORS}}(\sigma_{\mathtt{PORS}}, \mathsf{md}, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS}, \mathbf{R})\) \
15: \(\sigma_{\mathtt{HT}} \leftarrow \mathtt{sign}_{\mathtt{HT}}(pk_{\mathtt{PORS}}, \mathbf{SK}.\mathtt{seed}, \mathbf{PK}.\mathtt{seed}, \mathtt{idxTree}, \mathtt{idxLeaf})\) \
16: \(\sigma \leftarrow \mathbf{R} \parallel \sigma_{\mathtt{PORS}} \parallel \sigma_{\mathtt{HT}}\) \
17: **return** \(\sigma\)

13), and the corresponding `PORS+FP` public key is obtained (Line 14). Finally, the `PORS+FP` public key is signed (Line 15).

The message randomizer may be set in either a non-deterministic or deterministic way, depending on whether `addrnd` is provided as an input. For the “hedged” variant, `addrnd` is provided as an input, and `optRand` is set to `addrnd`. The hedged variant is the default and should be used on platforms where side-channel attacks are a concern. When using the hedged version, `addrnd` shall be an \(n\)-byte random value. While `addrnd` should ideally be generated by an random bit generator. For the deterministic variant, `addrnd` is not provided as an input, and `optRand` is set to \(\mathbf{PK}.\mathtt{seed}\), which results in signing being deterministic (i.e., signing the same message twice will result in the same signature). The deterministic variant is available for platforms where a random bit generator is not available.

<!-- PDF page 44 -->

### 1.11.3 Signature Verification

As with signature generation, `FlexTree` signature verification (Algorithm 24) begins by computing a message digest (Line 9) and then extracting `md` (Line 14), `idxTree` (Lines 10 and 12), and `idxLeaf` (Lines 11 and 13) from the digest. A candidate `PORS+FP` public key is then computed (Line 18), and the signature on the `PORS+FP` key is verified (Line 19). If this signature verification succeeds, then the correct `PORS+FP` public key was computed, and the signature \(\mathbf{SIG}\) on message `msg` is valid.

**Algorithm 24:** \(\mathtt{verifyInternal}_{\mathtt{SLH}}(\mathsf{msg}, \mathbf{SIG}, \mathbf{PK})\)

**Input:** Message \(\mathsf{msg}\), signature \(\mathbf{SIG}\), public key \(\mathbf{PK} = (\mathbf{PK}.\mathtt{seed}, \mathbf{PK}.\mathtt{root})\) \
**Output:** Boolean \
1: **if** \(\lvert\mathbf{SIG}\rvert \ne n + n^{\mathtt{FTS}}_{\mathtt{ctr}} + k \cdot n + m_{\mathtt{MAX}} \cdot n + d \cdot (n^{\mathtt{OTS}}_{\mathtt{ctr}} + \mathtt{len} \cdot n) + h \cdot n\) **then** \
2: &emsp;**return** false \
3: \(\mathrm{ADRS} \leftarrow \mathtt{toByte}(0, 32)\) \
4: \(\mathbf{R} \leftarrow \mathbf{SIG}.\mathtt{getR}()\) \
5: \(\mathbf{SIG}_{\mathtt{PORS}} \leftarrow \mathbf{SIG}.\mathtt{getSIG}_{\mathtt{PORS}}()\) \
6: \(ctr_{\mathtt{FTS}} \leftarrow \mathbf{SIG}_{\mathtt{PORS}}.\mathtt{getCounter}_{\mathtt{FTS}}()\) \
7: **if** \(ctr_{\mathtt{FTS}}\) is valid **then** \
8: &emsp;\(\mathbf{SIG}_{\mathtt{HT}} \leftarrow \mathbf{SIG}.\mathtt{getSIG}_{\mathtt{HT}}()\) \
9: &emsp;\(\mathtt{digest} \leftarrow \mathbf{H}_{\mathtt{MSG}}(\mathbf{R}, \mathbf{PK}.\mathtt{seed}, \mathbf{PK}.\mathtt{root}, \mathsf{msg})\) \
10: &emsp;\(\mathtt{idxTree} \leftarrow \mathtt{digest}[0 : \lceil (h - h_0)/8 \rceil]\) \
11: &emsp;\(\mathtt{idxLeaf} \leftarrow \mathtt{digest}[\lceil (h - h_0)/8 \rceil : \lceil (h - h_0)/8 \rceil + \lceil h_0/8 \rceil]\) \
12: &emsp;\(\mathtt{idxTree} \leftarrow \mathtt{toInt}(\mathtt{idxTree}, \lceil (h - h_0)/8 \rceil) \bmod 2^{h - h'}\) \
13: &emsp;\(\mathtt{idxLeaf} \leftarrow \mathtt{toInt}(\mathtt{idxLeaf}, \lceil h_0/8 \rceil) \bmod 2^{h_0}\) \
14: &emsp;\(\mathsf{md} \leftarrow \mathtt{digest}[\lceil (h - h_0)/8 \rceil + \lceil h_0/8 \rceil : \lceil (h - h_0)/8 \rceil + \lceil h_0/8 \rceil + n]\) \
15: &emsp;\(\mathrm{ADRS}.\mathtt{setTreeAddress}(\mathtt{idxTree})\) \
16: &emsp;\(\mathrm{ADRS}.\mathtt{setTypeAndClear}(\mathtt{PORS\_TREE})\) \
17: &emsp;\(\mathrm{ADRS}.\mathtt{setKeyPairAddress}(\mathtt{idxLeaf})\) \
18: &emsp;\(pk_{\mathtt{PORS}} \leftarrow \mathtt{pkFromSig}_{\mathtt{PORS}}(\mathbf{SIG}_{\mathtt{PORS}}, \mathsf{md}, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS}, \mathbf{R})\) \
19: &emsp;**return** \(\mathtt{verify}_{\mathtt{HT}}(pk_{\mathtt{PORS}}, \mathbf{SIG}_{\mathtt{HT}}, \mathbf{PK}.\mathtt{seed}, \mathtt{idxTree}, \mathtt{idxLeaf}, \mathbf{PK}.\mathtt{root})\) \
20: **else** \
21: &emsp;**return** false

## 1.12 Parameter Sets and Instantiations

We provide eight parameter sets as shown in Table 1.3. Each parameter set name indicates the bit security against generic classical attacks, and whether the parameter set was designed to create relatively small signatures (`s`) or to have relatively fast signature generation (`f`). A parameter set consists of parameters for the one-time signature (\(n\), \(\mathbf{w}\), \(z_b\) and `len`), `XMSS` and the `FlexTree` hypertree (\(h\), \(\mathbf{h}\) and \(d\)), the few-time signature (\(t\), \(k\) and \(m_{\mathtt{MAX}}\)) as well as instantiations for the cryptographic functions given in Table 1.4 and Table 1.5.

The functions described in Section 1.3 are instantiated differently in different algorithms

<!-- PDF page 45 -->

as shown in Table 1.4 and Table 1.5. The functions \(\mathbf{PRF}\), \(\mathbf{F}\), \(\mathbf{H}\), \(\mathbf{H}_{\mathtt{Root}}\) and \(\mathbf{T}_{\mathtt{len}}\) are heavily employed in key generation, signing and verification. To increase their efficiency, we pad the \(\mathbf{PK}.\mathtt{seed}\) input to one message block (i.e., 64 bytes) when the functions are instantiated with `SM3` (see Table 1.4). Since `SM3` is designed based on the Merkle-Damgård mode, this approach facilitates the reuse of intermediate state value after one-block computation. Finally, \(\mathrm{ADRS}^c\) in Table 1.4 represents the compressed address derived from \(\mathrm{ADRS}\), where \(\mathrm{ADRS}^c\).`layerAddr` is the lowest byte of \(\mathrm{ADRS}\).`layerAddr` and \(\mathrm{ADRS}^c\).`addrType` is the lowest byte of \(\mathrm{ADRS}\).`addrType`, \(\mathrm{ADRS}^c\).`treeAddr` is the lowest 8 bytes of \(\mathrm{ADRS}\).`treeAddr`. Therefore, the size of \(\mathrm{ADRS}^c\) is 22 bytes, which reduces the number of `SM3` compression function evaluations.

**Warning:** In this document, the cryptographic functions described in Section 1.3 are instantiated with hash functions or eXtended Output Functions (XOF) derived from `SM3`, which are provided in the `API_PKC.zip` file at `https://niccs.org.cn/niccs/Download/API/API_PKC.zip`. These functions are regarded as *ideal* primitives. For example, we assume that \(\mathtt{XOF}_{\mathtt{SM3}}(\mathsf{msg}, 8n)\) provides \(8n\)-bit (classical) security against (2nd) preimage attacks for all \(n \in \mathbb{Z}_+\) even though this is not the case in reality. In particular, we ignore the security flaws due to the Merkle-Damgård construction of `SM3` [5]. These instantiations are made to conform to the rules specified by NICCS and to facilitate performance comparisons among submitted algorithms. *The actual security strength of these instances may not reach the specified security level due to dedicated attacks on* `SM3` *and its derived functions.* Eventually, the cryptographic functions described in Section 1.3 should be instantiated with secure hash functions and XOFs.

<!-- PDF page 46 -->

**Table 1.3:** `FlexTree` parameter sets

| Algorithm | \(n\) | \(h\) | \(d\) | \(t\) | \(k\) | \(m_{\mathtt{MAX}}\) | \(\mathbf{w}\) | \(z_b\) | `len` | Classical Sec. (Bits) | Quantum Sec. (Bits) | SK Size (Bytes) | PK Size (Bytes) | Sig Size (Bytes) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `FlexTree-160s` | 20 | 67 | 9 | 42429 | 15 | 160 | \([32] \times [64]^{25}\) | 5 | 26 | 160 | 80 | 80 | 40 | 9580 |
| `FlexTree-160f` | 20 | 67 | 17 | 4721 | 27 | 155 | \([8] \times [16]^{39}\) | 1 | 40 | 160 | 80 | 80 | 40 | 18672 |
| `FlexTree-256s` | 32 | 67 | 10 | 81271 | 25 | 280 | \([64]^{42}\) | 4 | 42 | 256 | 128 | 128 | 64 | 25420 |
| `FlexTree-256f` | 32 | 68 | 17 | 16900 | 35 | 270 | \([8] \times [16]^{63}\) | 1 | 64 | 256 | 128 | 128 | 64 | 46856 |
| `FlexTree-384s` | 48 | 67 | 8 | 250491 | 35 | 398 | \([16]^{94}\) | 8 | 94 | 384 | 192 | 192 | 96 | 60180 |
| `FlexTree-384f` | 48 | 64 | 12 | 71828 | 53 | 486 | \([16]^{3} \times [32]^{74}\) | 2 | 77 | 384 | 192 | 192 | 96 | 73396 |
| `FlexTree-512s` | 64 | 66 | 8 | 429271 | 48 | 560 | \([32]^{101}\) | 7 | 101 | 512 | 256 | 256 | 128 | 94948 |
| `FlexTree-512f` | 64 | 66 | 11 | 181922 | 57 | 586 | \([16] \times [32]^{101}\) | 3 | 102 | 512 | 256 | 256 | 128 | 117296 |

<!-- PDF page 47 -->

**Table 1.4:** Definition of the functions for `FlexTree-160` and `FlexTree-256`

| Function | Definition |
| --- | --- |
| \(\mathbf{PRF}_{\mathtt{MSG}}(\mathbf{SK}.\mathtt{prf}, \mathtt{optRand}, M)\) | \(\mathtt{Trunc}_n(\mathtt{SM3}(\mathbf{SK}.\mathtt{prf} \parallel \mathtt{optRand} \parallel M))\) |
| \(\mathbf{H}_{\mathtt{MSG}}(\mathbf{R}, \mathbf{PK}.\mathtt{seed}, \mathbf{PK}.\mathtt{root}, M)\) | \(\mathtt{XOF}_{\mathtt{SM3}}(\mathbf{R} \parallel \mathbf{PK}.\mathtt{seed} \parallel \mathbf{PK}.\mathtt{root} \parallel M, 8m)\) |
| \(\mathbf{H}_{\mathtt{PORS}}(\mathbf{R}, \mathsf{md}, \mathtt{ctr})\) | \(\mathtt{XOF}_{\mathtt{SM3}}(\mathtt{SM3}(\mathbf{R} \parallel \mathsf{md} \parallel \mathtt{toByte}(0, 64 - 2n) \parallel \mathtt{ctr}), 8 \cdot (n + \lceil \log_2 \binom{t}{k} / 8 \rceil))\) |
| \(\mathbf{H}_{\mathtt{Root}}(\mathbf{PK}.\mathtt{seed}, \mathrm{ADRS}, M)\) | \(\mathtt{Trunc}_n(\mathtt{SM3}(\mathbf{PK}.\mathtt{seed} \parallel \mathtt{toByte}(0, 64 - n) \parallel \mathrm{ADRS}^c \parallel M, 8n))\) |
| \(\mathbf{PRF}(\mathbf{PK}.\mathtt{seed}, \mathbf{SK}.\mathtt{seed}, \mathrm{ADRS})\) | \(\mathtt{Trunc}_n(\mathtt{SM3}(\mathbf{PK}.\mathtt{seed} \parallel \mathtt{toByte}(0, 64 - n) \parallel \mathrm{ADRS}^c \parallel \mathbf{SK}.\mathtt{seed}, 8n))\) |
| \(\mathbf{F}(\mathbf{PK}.\mathtt{seed}, \mathrm{ADRS}, M_1)\) | \(\mathtt{Trunc}_n(\mathtt{SM3}(\mathbf{PK}.\mathtt{seed} \parallel \mathtt{toByte}(0, 64 - n) \parallel \mathrm{ADRS}^c \parallel M_1, 8n))\) |
| \(\mathbf{H}(\mathbf{PK}.\mathtt{seed}, \mathrm{ADRS}, M_2)\) | \(\mathtt{Trunc}_n(\mathtt{SM3}(\mathbf{PK}.\mathtt{seed} \parallel \mathtt{toByte}(0, 64 - n) \parallel \mathrm{ADRS}^c \parallel M_2, 8n))\) |
| \(\mathbf{T}_{\mathtt{len}}(\mathbf{PK}.\mathtt{seed}, \mathrm{ADRS}, M)\) | \(\mathtt{Trunc}_n(\mathtt{SM3}(\mathbf{PK}.\mathtt{seed} \parallel \mathtt{toByte}(0, 64 - n) \parallel \mathrm{ADRS}^c \parallel M, 8n))\) |

<!-- PDF page 48 -->

**Table 1.5:** Definition of the functions for `FlexTree-384` and `FlexTree-512`

| Function | Definition |
| --- | --- |
| \(\mathbf{PRF}_{\mathtt{MSG}}(\mathbf{SK}.\mathtt{prf}, \mathtt{optRand}, M)\) | \(\mathtt{XOF}_{\mathtt{SM3}}(\mathbf{SK}.\mathtt{prf} \parallel \mathtt{optRand} \parallel M, 8n)\) |
| \(\mathbf{H}_{\mathtt{MSG}}(\mathbf{R}, \mathbf{PK}.\mathtt{seed}, \mathbf{PK}.\mathtt{root}, M)\) | \(\mathtt{XOF}_{\mathtt{SM3}}(\mathbf{R} \parallel \mathbf{PK}.\mathtt{seed} \parallel \mathbf{PK}.\mathtt{root} \parallel M, 8m)\) |
| \(\mathbf{H}_{\mathtt{PORS}}(\mathbf{R}, \mathsf{md}, \mathtt{ctr})\) | \(\mathtt{XOF}_{\mathtt{SM3}}(\mathbf{R} \parallel \mathsf{md} \parallel \mathtt{ctr}, 8 \cdot (n + \lceil \log_2 \binom{t}{k} / 8 \rceil))\) |
| \(\mathbf{H}_{\mathtt{Root}}(\mathbf{PK}.\mathtt{seed}, \mathrm{ADRS}, M)\) | \(\mathtt{XOF}_{\mathtt{SM3}}(\mathbf{PK}.\mathtt{seed} \parallel \mathrm{ADRS} \parallel M, 8n)\) |
| \(\mathbf{PRF}(\mathbf{PK}.\mathtt{seed}, \mathbf{SK}.\mathtt{seed}, \mathrm{ADRS})\) | \(\mathtt{XOF}_{\mathtt{SM3}}(\mathbf{PK}.\mathtt{seed} \parallel \mathrm{ADRS} \parallel \mathbf{SK}.\mathtt{seed}, 8n)\) |
| \(\mathbf{F}(\mathbf{PK}.\mathtt{seed}, \mathrm{ADRS}, M_1)\) | \(\mathtt{XOF}_{\mathtt{SM3}}(\mathbf{PK}.\mathtt{seed} \parallel \mathrm{ADRS} \parallel M_1, 8n)\) |
| \(\mathbf{H}(\mathbf{PK}.\mathtt{seed}, \mathrm{ADRS}, M_2)\) | \(\mathtt{XOF}_{\mathtt{SM3}}(\mathbf{PK}.\mathtt{seed} \parallel \mathrm{ADRS} \parallel M_2, 8n)\) |
| \(\mathbf{T}_{\mathtt{len}}(\mathbf{PK}.\mathtt{seed}, \mathrm{ADRS}, M)\) | \(\mathtt{XOF}_{\mathtt{SM3}}(\mathbf{PK}.\mathtt{seed} \parallel \mathrm{ADRS} \parallel M, 8n)\) |

<!-- PDF page 49 -->

## Chapter 2

## Design Rationale

The `SPHINCS`\(^+\) framework provides the underlying architecture for modern quantum-resistant stateless hash-based signatures. Notable examples include the NIST standard `SLH-DSA` [6] and its recent variants [7, 3, 2, 4]. We extend the hypertree structure that underlies the `SPHINCS`\(^+\) framework by allowing trees of different heights to appear on different layers, and we plug generalized hash-based one-time signatures with chains of different lengths into the hypertree. Moreover, we optimize the few-time signatures based on the forced pruning technique. These optimizations lead to a larger design space, opening up the possibility for finer-grained trade-offs. This chapter gives the rationale behind the building blocks, including the inhomogeneous `WOTS`\(^\mathtt{C}\) one-time signature and the `PORS+FP` few-time signature, as well as the `FlexTree` hypertree framework.

### 2.1 Notations and Preliminaries

**Lemma 7.** Let \(x_0, \cdots, x_{d-1}\) be positive integers with \(x_0 \le x_1 \le \cdots \le x_{d-1}\) and \(x_0 + \cdots + x_{d-1} = h\). If \(\lvert x_i - x_j \rvert \le 1\) for any \((i, j) \in [d] \times [d]\), then \(x_0 = \cdots = x_{d-k-1} = \lfloor \frac{h}{d} \rfloor\) and \(x_{d-k} = \cdots = x_{d-1} = \lceil \frac{h}{d} \rceil\), where \(k = h - d \cdot \lfloor \frac{h}{d} \rfloor\).

*Proof.* See [2]. \(\square\)

**Definition 2.** For given positive integers \(A\) and \(l\), we define the notation

\[
\left\langle \frac{A}{l} \right\rangle = \min_{\substack{(x_0, \cdots, x_{l-1}) \in \mathbb{Z}_+^l \\ x_0 + \cdots + x_{l-1} = A}} \sum_{i=0}^{l-1} 2^{x_i} .
\]

**Lemma 8.** For given positive integers \(A\) and \(l\),

\[
\left\langle \frac{A}{l} \right\rangle = \min_{\substack{(x_0, \cdots, x_{l-1}) \in \mathbb{Z}_+^l \\ x_0 + \cdots + x_{l-1} = A}} \sum_{i=0}^{l-1} 2^{x_i} = (l - k) \cdot 2^{\lfloor A/l \rfloor} + k \cdot 2^{\lceil A/l \rceil} ,
\]

where \(k = A - l \cdot \lfloor \frac{A}{l} \rfloor\). That is, \(\sum_{i=0}^{l-1} 2^{x_i}\) reaches its minimum when \((l - k)\) \(x_i\)'s take on the value \(\lfloor \frac{A}{l} \rfloor\), and \(k\) \(x_i\)'s take on the value \(\lceil \frac{A}{l} \rceil\).

*Proof.* See [2]. \(\square\)

<!-- PDF page 50 -->

### 2.2 The Inhomogeneous `WOTS`\(^\mathtt{C}\) One-time Signature

In our framework, messages signed by the one-time signature scheme are typically roots of hash trees. We therefore restrict the one-time signature message space to \(\mathbb{B}^n\), the set of all \(n\)-byte strings. In addition, we present the construction using hash functions modeled as random oracles. We note, however, that modern hash-based one-time signatures rely on the so-called tweakable hash functions, and we expect all of our results to naturally carry over to that setting as well.

Let \(\mathsf{H} : \mathbb{F}_2^* \to \mathbb{F}_2^{8n}\) be a random oracle, \(z_b\) be a non-negative integer, \(\mathtt{len} \in \mathbb{Z}_+\), and \(\mathbf{w} = (w_0, \cdots, w_{\mathtt{len}-1}) \in \mathbb{Z}_+^{\mathtt{len}}\), such that \(\log_2 w_i \in \mathbb{N}\), and \(\log_2 w_0 + \cdots + \log_2 w_{\mathtt{len}-1} = 8n - z_b\). Then, we can construct a one-time signature scheme

\[
\mathsf{OTS}[\mathsf{H}, \mathbb{F}_2^{8n}, z_b, \mathtt{len}, \mathbf{w} = (w_0, \cdots, w_{l-1})] = (\mathsf{Gen}, \mathsf{Sign}, \mathsf{Ver})
\]

as follows.

**Construction 1.** \(\Phi = \mathsf{OTS}[\mathsf{H}, \mathbb{F}_2^{8n}, z_b, \mathtt{len}, \mathbf{w} = (w_0, \cdots, w_{l-1})] = (\mathsf{Gen}, \mathsf{Sign}, \mathsf{Ver})\) is a one-time signature scheme with message space \(\mathbb{F}_2^{8n}\) such that

- \((\mathsf{sk}, \mathsf{pk}) \leftarrow \mathsf{Gen}(1^{8n})\):
  - For \(i \in [\mathtt{len}]\): \(\mathsf{sk}_i \xleftarrow{\$} \mathbb{F}_2^{8n}\), \(\mathsf{pk}_i \leftarrow \mathsf{H}^{w_i - 1}(\mathsf{sk}_\mathsf{i})\)
  - \(\mathsf{sk} := (\mathsf{sk}_0, \cdots, \mathsf{sk}_{\mathtt{len}-1})\), \(\mathsf{pk} := (\mathsf{pk}_0, \cdots, \mathsf{pk}_{\mathtt{len}-1})\)

- \(\sigma \leftarrow \mathsf{Sign}(\mathsf{sk}, \mathsf{m})\):
  - Find \(\mathtt{ctr}\) such that \(\mathtt{leadingBits}(\mathsf{m}', z_b) = 0^{z_b}\) and \(\mathtt{IntSeq}_{\mathbf{w}}(\mathtt{trailingBits}(\mathsf{m}', 8n - z_b)) \in \mathcal{C}_\mathsf{s}\left(\prod_{j=0}^{l-1} [w_j]\right)\), where \(\mathsf{m}' \leftarrow \mathsf{H}(\mathtt{ctr} \parallel \mathsf{m})\) and \(\mathsf{s} = \left\lfloor \frac{(w_0 - 1) + \cdots + (w_{\mathtt{len}-1} - 1)}{2} \right\rfloor\)
  - \(x := (x_0, \cdots, x_{\mathtt{len}-1}) \leftarrow \mathtt{IntSeq}_{\mathbf{w}}(\mathtt{trailingBits}(\mathsf{m}', 8n - z_b))\)
  - For \(i \in [\mathtt{len}]\): \(\sigma_i \leftarrow \mathsf{H}^{x_i}(\mathsf{sk}_i)\)
  - \(\sigma := (\mathtt{ctr}, \sigma_0, \cdots, \sigma_{\mathtt{len}-1}) \in \mathbb{N} \times [w_0] \times \cdots \times [w_{\mathtt{len}-1}]\)

- \(b \leftarrow \mathsf{Ver}(\mathsf{pk}, \mathsf{m}, \sigma)\):
  - \((\mathtt{ctr}, y_0, \cdots, y_{\mathtt{len}-1}) \leftarrow \sigma\)
  - \(\mathsf{m}' \leftarrow \mathsf{H}(\mathtt{ctr} \parallel \mathsf{m})\)
  - \(x = (x_0, \cdots, x_{\mathtt{len}-1}) \leftarrow \mathtt{IntSeq}_{\mathbf{w}}(\mathtt{trailingBits}(\mathsf{m}', 8n - z_b))\)
  - For \(i \in [\mathtt{len}]\): \(\mathsf{pk}_i' \leftarrow \mathsf{H}^{w_i - 1 - x_i}(y_i)\)
  - \(b := (\mathsf{pk}_0 = \mathsf{pk}_0') \wedge \cdots \wedge (\mathsf{pk}_{\mathtt{len}-1} = \mathsf{pk}_{\mathtt{len}-1}')\)

Note that in existing one-time signatures employed in hash-based signature schemes [6, 3, 8, 7], \(w_0 = \cdots = w_{l-1} = w\), that is, the virtual hash chains produced by the schemes are of the same length. However, we emphasize that the security proofs for one-time signature schemes based on hash chains with the same length naturally carry over to the general case where \((w_0, \cdots, w_{l-1})\) can take any value in \(\mathbb{Z}_+^{\mathtt{len}}\). Allowing chains with different lengths enlarges the design space, potentially leading to improved signature size, signing and verification performance.

<!-- PDF page 51 -->

Let \(\mathfrak{C}_{\mathsf{Sign}}(\Phi)\), \(\mathfrak{C}_{\mathsf{Ver}}(\Phi)\), and \(\mathfrak{C}_{\mathsf{Size}}(\Phi)\) denote the signing cost, verification cost, and signature size of \(\Phi\), respectively. According to Construction 1, we have the following estimation

\[
\begin{cases}
\mathfrak{C}_{\mathsf{Size}}(\Phi) = n_{\mathtt{ctr}}^{\mathtt{OTS}} + \mathtt{len} \cdot n \\
\mathfrak{C}_{\mathsf{Sign}}(\Phi) = \dfrac{2^{z_b} \cdot \prod_{j=0}^{\mathtt{len}-1} w_j}{\left\lvert \mathcal{C}_{\mathsf{s}}\left(\prod_{j=0}^{l-1} [w_j]\right) \right\rvert} + \left\lfloor \dfrac{(w_0 - 1) + \cdots + (w_{\mathtt{len}-1} - 1)}{2} \right\rfloor + \mathtt{len} \\
\mathfrak{C}_{\mathsf{Ver}}(\Phi) = \left\lceil \dfrac{(w_0 - 1) + \cdots + (w_{\mathtt{len}-1} - 1)}{2} \right\rceil
\end{cases}
, \tag{2.1}
\]

where the unit for \(\mathfrak{C}_{\mathsf{Sign}}(\Psi)\) and \(\mathfrak{C}_{\mathsf{Ver}}(\Psi)\) is the number of hash function evaluations and the unit for \(\mathfrak{C}_{\mathsf{Size}}(\Psi)\) is the number of bytes.

### 2.3 The `PORS+FP` Few-time Signature Scheme

In this section, we describe the rationale behind the `PORS+FP` few-time signature scheme. Unlike one-time signatures, whose security guarantee applies only to a single use of each key, the security of a `PORS+FP` key degrades gradually as the number of signatures increases. `PORS+FP` improves upon the `PORS` few-time signature scheme [9, 10] with the forced-pruning technique, which rejects subsets whose pruned authentication set exceeds a fixed size.

#### 2.3.1 `PORS`: PRNG to Obtain a Random Subset

Let \(n\), \(t\), and \(k\) be positive integers with \(k < t\). The `PORS` private key contains \(t\) secret values \(x_0, x_1, \cdots, x_{t-1}\) in \(\mathbb{B}^n\). The public key is the root of the Merkle tree (called `PORS` tree) constructed with \(y_0 = \mathbf{F}_0(x_0), \cdots, y_{t-1} = \mathbf{F}_{t-1}(x_{t-1})\) being the leaf nodes, where \(\{\mathbf{F}_i : \mathbb{F}_2^* \to \mathbb{B}^n\}\) is a family of hash functions. To sign a message \(\mathsf{msg}\), we hash \(\mathsf{msg}\) with a hash function \(\mathcal{H} : \mathbb{F}_2^* \to \binom{[t]}{k}\). Let \(\mathcal{I} = \mathcal{H}(\mathsf{msg})\). The signature on \(\mathsf{msg}\) contains the secret values in \(\{x_i : i \in \mathcal{I}\}\) and the authentication nodes for the leaf nodes in \(\{y_i : i \in \mathcal{I}\}\). A trivial approach is to include the \(k\) authentication paths for \(\{y_i : i \in \mathcal{I}\}\). However, there are a lot of redundancies in the resulting set of authentication nodes. For a given set \(\mathcal{I}\), the `octopus` function (Algorithm 18) optimally prunes the \(k\) authentication paths and outputs the minimum set of authentication nodes with which it is sufficient to compute the root of the `PORS` tree based on the revealed elements in \(\{x_i : i \in \mathcal{I}\}\). However, the number of nodes saved by pruning depends on the exact locations of the nodes in \(\mathcal{I}\), and thus `PORS` has signatures of variable length. Two examples are given in Figure 2.1 and Figure 2.2, where for \(\mathcal{I} = \{1, 6, 7, 8\}\) there are 6 nodes in `octopus`\((\mathcal{I})\) and for \(\mathcal{I} = \{4, 5, 6, 7\}\) there are only 2 nodes in `octopus`\((\mathcal{I})\).

#### 2.3.2 Limiting the Number of Authentication Nodes

In `PORS+FP`, for given \((n, t, k)\), to ensure a small signature size, we introduce a new parameter \(m_{\mathtt{MAX}}\). To sign a message \(\mathsf{msg}\), we repeatedly hash it with an \(n_{\mathtt{ctr}}^{\mathtt{FTS}}\)-byte counter until we identify \(\mathtt{ctr}\) such that

\[
\mathtt{octopus}(\mathcal{H}(\mathtt{ctr} \parallel \mathsf{msg})) \le m_{\mathtt{MAX}}. \tag{2.2}
\]

Then the `PORS+FP` signature on \(\mathsf{msg}\) contains the counter \(\mathtt{ctr}\), \(x_i : i \in \mathcal{I}\), and the authentication nodes indexed by `octopus`\((\mathcal{I})\), where \(\mathcal{I} = \mathcal{H}(\mathtt{ctr} \parallel \mathsf{msg})\). Note that the signature is zero padded to fixed length of \(n_{\mathtt{ctr}}^{\mathtt{FTS}} + m_{\mathtt{MAX}} \cdot n\) bytes.

<!-- PDF page 52 -->

**Figure 2.1:** The set of authentication nodes for \(\mathcal{I} = \{1, 6, 7, 8\}\)

> **[Figure description]** Binary tree; each node is a circle labeled with its index within its level (no other text). Levels from the root: level 0: 0; level 1: 0, 1; level 2: 0, 1, 2, 3; level 3: 0, 1, 2, 3, 4, 5, 6, 7; level 4 (leaves): 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13. Edges (parent -> children): level 0 node 0 -> level 1 nodes 0, 1; level 1 node 0 -> level 2 nodes 0, 1; level 1 node 1 -> level 2 nodes 2, 3; level 2 node 0 -> level 3 nodes 0, 1; level 2 node 1 -> level 3 nodes 2, 3; level 2 node 2 -> level 3 nodes 4, 5; level 2 node 3 -> level 3 nodes 6, 7; level 3 node i -> leaves 2i, 2i+1 for i = 0, 1, 2, 3, 4, 5, 6 (node 0 -> leaves 0, 1; 1 -> 2, 3; 2 -> 4, 5; 3 -> 6, 7; 4 -> 8, 9; 5 -> 10, 11; 6 -> 12, 13); level 3 node 7 has no children.
>
> Node colors: red leaves 1, 6, 7, 8 (the set \(\mathcal{I}\)); green (authentication) nodes: leaf 0, leaf 9, level 3 nodes 1, 2, 5, and level 2 node 3; all other nodes gray.

**Figure 2.2:** The set of authentication nodes for \(\mathcal{I} = \{4, 5, 6, 7\}\)

> **[Figure description]** Binary tree; each node is a circle labeled with its index within its level (no other text). Levels from the root: level 0: 0; level 1: 0, 1; level 2: 0, 1, 2, 3; level 3: 0, 1, 2, 3, 4, 5, 6, 7; level 4 (leaves): 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13. Edges (parent -> children): level 0 node 0 -> level 1 nodes 0, 1; level 1 node 0 -> level 2 nodes 0, 1; level 1 node 1 -> level 2 nodes 2, 3; level 2 node 0 -> level 3 nodes 0, 1; level 2 node 1 -> level 3 nodes 2, 3; level 2 node 2 -> level 3 nodes 4, 5; level 2 node 3 -> level 3 nodes 6, 7; level 3 node i -> leaves 2i, 2i+1 for i = 0, 1, 2, 3, 4, 5, 6 (node 0 -> leaves 0, 1; 1 -> 2, 3; 2 -> 4, 5; 3 -> 6, 7; 4 -> 8, 9; 5 -> 10, 11; 6 -> 12, 13); level 3 node 7 has no children.
>
> Node colors: red leaves 4, 5, 6, 7 (the set \(\mathcal{I}\)); green (authentication) nodes: level 2 node 0 and level 1 node 1; all other nodes gray.

Since the signing process is tasked with finding a counter \(\mathtt{ctr}\) fulfilling Equation (2.2), it is important to determine the probability

\[
\tau(t, k, m_{\mathtt{MAX}}) = \Pr[\mathtt{octopus}(\mathcal{I}) \le m_{\mathtt{MAX}}]
\]

for a randomly generated \(k\)-element subset \(\mathcal{I} \subseteq [t]\). Let \(\theta(t, k)\) be the random variable denoting the number of elements in `octopus`\((\mathcal{I})\) for a uniformly random set \(\mathcal{I} \in \binom{[t]}{k}\). Then,

\[
\tau(t, k, m_{\mathtt{MAX}}) = \sum_{m=0}^{m_{\mathtt{MAX}}} \Pr[\theta(t, k) = m]. \tag{2.3}
\]

We refer the reader to [4] for the method for computing \(\Pr[\theta(t, k) = m]\).

### 2.4 The `FlexTree` Hypertree

The structure of the `FlexTree` virtual hypertree is described in Section 1.4. In our scheme, the height of the `XMSS` trees in layer \(i\) of the \(d\)-layer hypertree is \(h_i\), while in existing hash-based signature schemes, \(h_0 = \cdots = h_{d-1}\). In short, we allow trees in different layers to be of different heights (but trees in the same layer are of the same height), which enlarges

<!-- PDF page 53 -->

the design space. Let \(\mathfrak{C}_{\mathsf{Sign}}(\Psi)\), \(\mathfrak{C}_{\mathsf{Ver}}(\Psi)\), and \(\mathfrak{C}_{\mathsf{Size}}(\Psi)\) denotes the signing cost, verification cost, and signature size of \(\Psi\) respectively for the hypertree signature described in Section 1.9. Then, we have the following estimation

\[
\begin{cases}
\mathfrak{C}_{\mathsf{Size}}(\Psi) = d \cdot (n_{\mathtt{ctr}}^{\mathtt{OTS}} + \mathtt{len} \cdot n) + h \cdot n \\
\mathfrak{C}_{\mathsf{Sign}}(\Psi) = d \cdot \left(2^{z_b} + \left\lfloor \dfrac{(w_0 - 1) + \cdots + (w_{l-1} - 1)}{2} \right\rfloor + l\right) + (2^{h_0} - 1) + \cdots + (2^{h_{d-1}} - 1) \\
\mathfrak{C}_{\mathsf{Ver}}(\Psi) = d \cdot \left(\left\lceil \dfrac{(w_0 - 1) + \cdots + (w_{l-1} - 1)}{2} \right\rceil\right) + h
\end{cases}
, \tag{2.4}
\]

where the unit for \(\mathfrak{C}_{\mathsf{Sign}}(\Psi)\) and \(\mathfrak{C}_{\mathsf{Ver}}(\Psi)\) is the number of hash function evaluations and the unit for \(\mathfrak{C}_{\mathsf{Size}}(\Psi)\) is the number of bytes. For a given value of \((n_{\mathtt{ctr}}^{\mathtt{OTS}}, n_{\mathtt{ctr}}^{\mathtt{FTS}}, \mathtt{len}, \mathbf{w}, h, d, n, z_b)\), according to Lemma 8 and Equation (2.4), setting \(h_0 = \cdots = h_{k-1} = \lceil \frac{h}{d} \rceil\) and \(h_k = \cdots = h_{d-1} = \lfloor \frac{h}{d} \rfloor\) minimizes \(\mathfrak{C}_{\mathsf{Sign}}(\Psi)\), i.e., there is in essence a unique optimal value for \((h_0, \cdots, h_{d-1})\). Note that we choose \(h_0 = \cdots = h_{k-1} = \lceil \frac{h}{d} \rceil\) rather than \(h_0 = \cdots = h_{k-1} = \lfloor \frac{h}{d} \rfloor\) since it leads to better performance for `FlexTree` key generation.

<!-- PDF page 54 -->

<!-- blank page -->

<!-- PDF page 55 -->

## Chapter 3

## Security Analysis

In this chapter, we analyze the security of `FlexTree`. Since `FlexTree` follows the general `SPHINCS`\(^+\)/`SPHINCS`\(^+\)`C` design and only optimizes its components, we do not give a new proof. Instead, in Section 3.1, we explain how the known security reductions carry over to our setting and note the additional point of generalizing the interleaved target subset resilience (ITSR) property for `PORS+FP`. Then, in Section 3.2, we analyze the concrete security of the proposed parameter sets.

### 3.1 Security Reduction

`FlexTree` does not require a fundamentally new proof. At the reduction level, it follows the `SPHINCS`\(^+\)/`SPHINCS`\(^+\)`C` proof strategy, with optimized one-time signature, hypertree, and few-time-signature components. Changes to the one-time signature and hypertree affect only bookkeeping, while replacing `FORS` by `PORS+FP` requires a generalization of ITSR at the few-time-signature layer.

For the one-time-signature layer, the proof is the same as for `WOTS`\(^\mathtt{C}\) [3]. It only relies on the signed-digest encoding being injective and incomparable, which forces any valid forgery must move strictly earlier on at least one hash chain. This property also holds for our inhomogeneous `WOTS`\(^\mathtt{C}\); using chain lengths \((w_0, \ldots, w_{l-1})\) therefore changes only the bookkeeping and concrete bound, not the reduction itself.

The same applies to the hypertree. In `SPHINCS`\(^+\) [11], each XMSS layer signs the root of the layer below, allowing the verifier to reconstruct the public root. The proof only requires that each layer produces a valid XMSS signature; the actual heights of the layers do not affect the reduction. Replacing the uniform height \(h/d\) with layer heights \(h_0, \ldots, h_{d-1}\), where \(\sum_{i=0}^{d-1} h_i = h\), changes only the number of authentication nodes per layer and leaving the reduction unchanged.

The main additional point in `FlexTree` is the few-time-signature component. In `SPHINCS`\(^+\), \(\mathbf{H}_{\mathtt{MSG}}\) must satisfy the ITSR property for the few-time-signature layer, which ensures that an adversary cannot forge a fresh message whose selected instance and leaves have all been revealed previously.

In `FlexTree`, a `PORS+FP` instance consists of a single tree, and \(\mathbf{H}_{\mathtt{PORS}}\) selects a \(k\)-element subset \(I \subseteq [t]\). The ITSR property can be naturally generalized to this selection procedure \((R, \mathsf{msg}, \mathtt{ctr}) \mapsto (\mathtt{idxTree}, \mathtt{idxLeaf}, I)\), where \((\mathtt{idxTree}, \mathtt{idxLeaf})\) identifies the selected `PORS+FP` instance and \(I\) is the accepted `PORS+FP` subset. The generalized property requires that an adversary cannot find a fresh input whose subset \(I\), *passing the pruning condition*,

<!-- PDF page 56 -->

is fully contained in previously revealed leaves for that instance.

Once this generalized subset-resilience property holds, the security of `FlexTree` follows directly from the existing reductions. The concrete impact is discussed in Section 3.2.

### 3.2 Concrete Security

We focus on our security analysis on the case where an attacker forges a `FlexTree` signature by forging a `PORS+FP` few-time signature for a unsigned message based on the information released as part of many `FlexTree` signatures issued previously without computing a (2nd) preimage of the underlying hash functions. Other strategies of generating a forgery are either covered by the existing analysis of the `SPHINCS`\(^+\) framework or have a trivial complexity of about \(\mathcal{O}(2^{8n})\).

Let \(q_{\mathtt{sig}}\) be the number of signing queries overall. Then, the probability that a given `PORS+FP` instance is used exactly \(q\) times is about

\[
\phi(q) = \binom{q_{\mathtt{sig}}}{q} \left(1 - \frac{1}{2^h}\right)^{q_{\mathtt{sig}} - q} \left(\frac{1}{2^h}\right)^q . \tag{3.1}
\]

Let \(p_{\mathtt{Succ}}^{\mathtt{FTS}}(q)\) be the probability that any given \(q\) signing queries of a specific `PORS+FP` instance can be used to successfully produce a forgery. Then, the probability \(p_{\mathtt{Succ}}(q_{\mathtt{sig}})\) of successfully producing a `FlexTree` signature with \(q_{\mathtt{sig}}\) signing queries is about

\[
p_{\mathtt{Succ}}(q_{\mathtt{sig}}) = \sum_{q=0}^{q_{\mathtt{sig}}} \binom{q_{\mathtt{sig}}}{q} \left(1 - \frac{1}{2^h}\right)^{q_{\mathtt{sig}} - q} \left(\frac{1}{2^h}\right)^q p_{\mathtt{Succ}}^{\mathtt{FTS}}(q). \tag{3.2}
\]

Next, we show how to compute \(p_{\mathtt{Succ}}^{\mathtt{FTS}}(q)\). Let the \(q\) signing queries lead to \(q\) `PORS+FP` signatures for \(\mathsf{md}_0, \cdots, \mathsf{md}_{q-1}\) with counter values \(\mathtt{ctr}_0, \cdots, \mathtt{ctr}_{q-1}\). Define

\[
\mathcal{I}_j = \rho^{\binom{[t]}{k}} \left(\mathbf{H}_{\mathtt{PORS}}(\mathtt{ctr}_j, \mathsf{md}_j) \bmod \binom{t}{k}\right) . \quad 0 \le j < q. \tag{3.3}
\]

To produce a forgery for a randomly generated \(\mathsf{md}\), the adversary must find \(\mathtt{ctr}\) such that \(\lvert \mathtt{octopus}(\mathcal{J}) \rvert \le m_{\mathtt{MAX}}\) and \(\mathcal{J} \subseteq \mathcal{I}_0 \cup \cdots \cup \mathcal{I}_{q-1} \subseteq [t]\), where

\[
\mathcal{J} = \rho^{\binom{[t]}{k}} \left(\mathbf{H}_{\mathtt{PORS}}(\mathtt{ctr}, \mathsf{md}) \bmod \binom{t}{k}\right) .
\]

Consequently, the probability \(p_{\mathtt{Succ}}^{\mathtt{FTS}}(q)\) can be evaluated as

\[
\begin{aligned}
p_{\mathtt{Succ}}^{\mathtt{FTS}}(q) &= \Pr\left[ \lvert \mathtt{octopus}(\mathcal{J}) \rvert \le m_{\mathtt{MAX}} \ \wedge\ \mathcal{J} \subseteq \cup_{j=0}^{q-1} \mathcal{I}_j \right] \\
&= \Pr\left[ \lvert \mathtt{octopus}(\mathcal{J}) \rvert \le m_{\mathtt{MAX}} \right] \cdot \Pr\left[ \mathcal{J} \subseteq \cup_{j=0}^{q-1} \mathcal{I}_j \ \middle\vert\ \lvert \mathtt{octopus}(\mathcal{J}) \rvert \le m_{\mathtt{MAX}} \right] \\
&= \tau(t, k, m_{\mathtt{MAX}}) \cdot \Pr\left[ \mathcal{J} \subseteq \cup_{j=0}^{q-1} \mathcal{I}_j \ \middle\vert\ \lvert \mathtt{octopus}(\mathcal{J}) \rvert \le m_{\mathtt{MAX}} \right],
\end{aligned}
\tag{3.4}
\]

where \(\tau(t, k, m_{\mathtt{MAX}}) = \Pr[\lvert \mathtt{octopus}(\mathcal{I}) \rvert \le m_{\mathtt{MAX}}]\) for a randomly generated \(k\)-element set \(\mathcal{I} \in \binom{[t]}{k}\), which is exactly the probability that an iteration of the loop in Algorithm 19 (Lines 3 through 7) succeeds. Moreover,

\[
\Pr\left[ \mathcal{J} \subseteq \cup_{j=0}^{q-1} \mathcal{I}_j \ \middle\vert\ \lvert \mathtt{octopus}(\mathcal{J}) \rvert \le m_{\mathtt{MAX}} \right] = \frac{\binom{\lvert \cup_{j=0}^{q-1} \mathcal{I}_j \rvert}{k}}{\tau(t, k, m_{\mathtt{MAX}}) \cdot \binom{t}{k}} \le \frac{\binom{k \cdot q}{k}}{\tau(t, k, m_{\mathtt{MAX}}) \cdot \binom{t}{k}} . \tag{3.5}
\]

<!-- PDF page 57 -->

Combining Equation (3.4) and Equation (3.5) gives

\[
p_{\mathtt{Succ}}^{\mathtt{FTS}}(q) \le \frac{\binom{k \cdot q}{k}}{\binom{t}{k}} = \frac{(k \cdot q)!\,(t - k)!}{(k \cdot q - k)!\,t!} . \tag{3.6}
\]

Note that \(p_{\mathtt{Succ}}^{\mathtt{FTS}}(q)\) is independent of \(\tau(t, k, m_{\mathtt{MAX}})\), and hence independent of \(m_{\mathtt{MAX}}\). Finally, Equation (3.2) and Equation (3.6) lead to the following formula

\[
\min\left\{ 8n, -\log_2 \left( \sum_{q=0}^{q_{\mathtt{sig}}} \binom{q_{\mathtt{sig}}}{q} \left(1 - \frac{1}{2^h}\right)^{q_{\mathtt{sig}} - q} \left(\frac{1}{2^h}\right)^q \frac{(k \cdot q)!\,(t - k)!}{(k \cdot q - k)!\,t!} \right) \right\} . \tag{3.7}
\]

<!-- PDF page 58 -->

<!-- blank page -->

<!-- PDF page 59 -->

## Chapter 4

## Performance Analysis

In this chapter, we analyze the performance of our design, implement instances with the parameter sets defined in Section 1.12, and report on benchmark results.

### 4.1 Theoretical Performance Analysis

A FlexTree signature contains an \(n\)-byte randomizer, a \((n^{\mathtt{FTS}}_{\mathtt{ctr}} + k \cdot n + m_{\mathtt{MAX}} \cdot n)\)-byte PORS+FP signature, \(d\) \((n^{\mathtt{OTS}}_{\mathtt{ctr}} + \mathtt{len} \cdot n)\)-byte \(\mathtt{WOTS}^{\mathtt{C}}\) signatures, and \(h\) \(n\)-byte authentication nodes. Therefore, the total size of a FlexTree signature is

\[
n + (n^{\mathtt{FTS}}_{\mathtt{ctr}} + k \cdot n + m_{\mathtt{MAX}} \cdot n) + d \cdot (n^{\mathtt{OTS}}_{\mathtt{ctr}} + \mathtt{len} \cdot n) + h \cdot n \tag{4.1}
\]

bytes in length. Next, we analyze the performances of key generation, signing, and verification in terms of the number of hash function calls.

**Key Generation Performance.** The complexity of key generation is dominated by the complexity of computing the root of the top-level XMSS tree (Line 3 of Algorithm 22). Let \(\mathfrak{C}_{\mathtt{xmssNode}}(z)\) be the number of hash function evaluations of

\[
\mathtt{xmssNode}(\mathbf{SK}.\mathtt{seed}, i, z, \mathbf{PK}.\mathtt{seed}, \mathrm{ADRS}).
\]

Then, according to Algorithm 11, we have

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

**Signing Performance.** The FlexTree signing process involves 1 hash function call to compute the initial `digest`, one PORS+FP signing operation, one call to \(\mathtt{pkFromSig}_{\mathtt{PORS}}()\) to compute the PORS tree (Algorithm 20), \(d\) \(\mathtt{WOTS}^{\mathtt{C}}\) signing operations, the computation of \(h\) authentication nodes, and \(d - 1\) calls to \(\mathtt{pkFromSig}_{\mathtt{XMSS}}()\) to compute the roots of the XMSS

<!-- PDF page 60 -->

trees (Algorithm 13), requiring \(h\) hash evaluations in total.

Let us first investigate the total complexity \(\mathfrak{C}_{\mathtt{FTS}}(t, k, m_{\mathtt{MAX}})\) of one PORS+FP signing operation and one call to \(\mathtt{pkFromSig}_{\mathtt{PORS}}()\). For \(1 \le k \le t\), we denote \(M(t, k)\) the random variable corresponding \(\mathtt{octopus}(I)\) when \(I\) is chosen uniformly from \(\binom{[t]}{k}\). We further define

\[
\tau(t, k, m_{\mathtt{MAX}}) = \Pr[M(t, k) \le m_{\mathtt{MAX}}] = \sum_{m=0}^{m_{\mathtt{MAX}}} \Pr[M(t, k) = m]. \tag{4.4}
\]

One signing operation of PORS+FP involves about \(\tau(t, k, m_{\mathtt{MAX}})^{-1}\) calls to \(\mathbf{H}_{\mathtt{PORS}}\) (Line **??** of Algorithm 19). Then, the remaining part for generating the PORS+FP signature and computing the PORS+FP public key can be obtained by re-computing the necessary values associated with nodes of the PORS tree using at most \(3t - 1\) hash evaluations, \(t\) hash evaluations for generating the \(t\) secret \(n\)-byte elements, \(t\) hash evaluations for computing the leaf nodes of the PORS+FP tree, and \(t - 1\) hash evaluations for deriving the interior nodes according to Lemma 4. In short,

\[
\mathfrak{C}_{\mathtt{FTS}}(t, k, m_{\mathtt{MAX}}) \le \tau(t, k, m_{\mathtt{MAX}})^{-1} + 3t - 1.
\]

To generate one \(\mathtt{WOTS}^{\mathtt{C}}\) signature, it takes about

\[
\mathfrak{C}_{\mathtt{Sign}_{\mathtt{OTS}}}(z_b, \mathbf{w}, \mathtt{len}) = \frac{2^{z_b} \cdot \prod_{j=0}^{\mathtt{len}-1} w_j}{\left\lvert \mathcal{C}_{\mathsf{s}} \left( \prod_{j=0}^{\mathtt{len}-1} [w_j] \right) \right\rvert} + \left\lfloor \frac{(w_0 - 1) + \cdots + (w_{\mathtt{len}-1} - 1)}{2} \right\rfloor + \mathtt{len} \tag{4.5}
\]

hash evaluations. Let \(\mathfrak{C}_{\mathtt{xmssAuth}}(h_i)\) be the number of hash evaluations required to compute the authentication nodes of an XMSS tree with height \(h_i\). Then,

\[
\begin{aligned}
\mathfrak{C}_{\mathtt{xmssAuth}}(h_i) &= \mathfrak{C}_{\mathtt{xmssNode}}(0) + \cdots + \mathfrak{C}_{\mathtt{xmssNode}}(h_i - 1) \\
&= (\mathfrak{C}_{\mathtt{xmssNode}}(0) \cdot 2^0 + 2^0 - 1) + \cdots + (\mathfrak{C}_{\mathtt{xmssNode}}(0) \cdot 2^{h_i - 1} + 2^{h_i - 1} - 1) \\
&= \mathfrak{C}_{\mathtt{xmssNode}}(0) \cdot (2^{h_i} - 1) + (2^{h_i} - 1) - h_i.
\end{aligned} \tag{4.6}
\]

Consequently, the signing process takes about \(1 + \mathfrak{C}_{\mathtt{FTS}}(t, k, m_{\mathtt{MAX}}) + d \cdot \mathfrak{C}_{\mathtt{Sign}_{\mathtt{OTS}}}(z_b, \mathbf{w}, \mathtt{len}) + \sum_{i=0}^{d-1} \mathfrak{C}_{\mathtt{xmssAuth}}(h_i) + h\), which is

\[
1 + \mathfrak{C}_{\mathtt{FTS}}(t, k, m_{\mathtt{MAX}}) + d \cdot \mathfrak{C}_{\mathtt{Sign}_{\mathtt{OTS}}}(z_b, \mathbf{w}, \mathtt{len}) + (\mathfrak{C}_{\mathtt{xmssNode}}(0) + 1) \left( \left( \sum_{i=0}^{d-1} 2^{h_i} \right) - d \right) .
\]

hash evaluations to generate one FlexTree signature.

**Verification Performance.** Verification involves one hash call to compute the initial `digest`. One call to \(\mathtt{pkFromSig}_{\mathtt{PORS}}()\), which requires \(2k + m_{\mathtt{MAX}}\) hash function calls. One call to \(\mathtt{verify}_{\mathtt{HT}}()\), which requires \(\left\lceil \frac{(w_0 - 1) + \cdots + (w_{l-1} - 1)}{2} \right\rceil \cdot d + h\) hash function calls. It takes

\[
1 + (2k + m_{\mathtt{MAX}}) + \left( \left\lceil \frac{(w_0 - 1) + \cdots + (w_{l-1} - 1)}{2} \right\rceil \cdot d + h \right) \tag{4.7}
\]

hash evaluations to verify one FlexTree signature.

<!-- PDF page 61 -->

### 4.2 Implementations and Benchmarks

We implement the FlexTree instances for the defined parameter sets given in Section 1.12, the theoretical analysis are listed in Table 4.1, and the benchmark resulting cycle counts with AVX2-optimized are listed in Table 4.2. All of the results are obtained from running our codes compiled with `gcc-11.4.0-O3-march=native-fomit-frame-pointer-flto` on a `Ubuntu 22.04` machine with `Intel Core i5-1135G7` CPU and 16GB RAM. It should be noted that, in the AVX2-optimized implementation, we did not optimize the hash function itself. Instead, we still use the reference hash implementation provided in the official API `API_PKC.zip`.

**Table 4.1:** A theoretical analysis of the performance of the proposed signature algorithms

| Scheme | PK Size (Bytes) | SK Size (Bytes) | Signature Size (Bytes) | Signing (#Hash call) | Verification (#Hash call) |
| --- | --- | --- | --- | --- | --- |
| `FlexTree-160s` | 40 | 80 | 9580 | 2904774 | 7485 |
| `FlexTree-160f` | 40 | 80 | 18672 | 179947 | 5309 |
| `FlexTree-256s` | 64 | 128 | 25420 | 3204392 | 13628 |
| `FlexTree-256f` | 64 | 128 | 46856 | 322360 | 8501 |
| `FlexTree-384s` | 96 | 192 | 60180 | 5213804 | 6176 |
| `FlexTree-384f` | 96 | 192 | 73396 | 1448594 | 14697 |
| `FlexTree-512s` | 128 | 256 | 94948 | 9790642 | 13251 |
| `FlexTree-512f` | 128 | 256 | 117296 | 2836460 | 18070 |

**Table 4.2:** Benchmark results for the proposed signature algorithms

| Scheme | Key Generation (cycles) | Signing (cycles) | Verification (cycles) |
| --- | --- | --- | --- |
| `FlexTree-160s` | 383060529 | 5352451776 | 15968409 |
| `FlexTree-160f` | 9469379 | 357385366 | 10040305 |
| `FlexTree-256s` | 320854711 | 6035907933 | 25656773 |
| `FlexTree-256f` | 30299023 | 631705174 | 16529014 |
| `FlexTree-384s` | 2196682769 | 29385127065 | 35611026 |
| `FlexTree-384f` | 433413563 | 8211487016 | 82910827 |
| `FlexTree-512s` | 4598138941 | 55872250662 | 77376535 |
| `FlexTree-512f` | 1166834498 | 16427153023 | 103800840 |

### 4.3 Comparison with NIST Standard SLH-DSA

We compare the benchmark results of our FlexTree algorithm, whose underlying hash function is SHAKE, with NIST Standard `SLH-DSA` at the 256-bit security level. As can be observed, our scheme achieves a significant advantage in signature size(14.7% in `256s` and 6% in `256f`) and also provides faster signing performance. The only noticeable cost is the verification time of the `FlexTree-256s` instance. However, since verification is already relatively

<!-- PDF page 62 -->

fast in absolute terms, we consider this overhead acceptable. Moreover, the verification time of `FlexTree-256s` is faster than `SPHINCS+C-256s`.

**Table 4.3:** Performance comparison between SPHINCS<sup>+</sup>-SHAKE-256\* and `FlexTree-SHAKE-256*`

| Scheme | Key Generation (cycles) | Signing (cycles) | Verification (cycles) | Size (Bytes) |
| --- | --- | --- | --- | --- |
| SPHINCS<sup>+</sup>-SHAKE-256s | 54344637 | 639915462 | 1204508 | 29792 |
| `FlexTree-SHAKE-256s` | 32616202 | 619226941 | 3105477 | 25420 |
| SPHINCS<sup>+</sup>-SHAKE-256f | 3396239 | 67462413 | 2255661 | 49856 |
| `FlexTree-SHAKE-256f` | 3162953 | 66067627 | 2110293 | 46856 |

<!-- PDF page 63 -->

## Chapter 5

## Feature Overview

In this chapter, we summarize the new techniques employed in our design to reduce the cost and improve the performance of stateless hash-based signature schemes. We also discuss the advantages and limitations of the FlexTree hash-based signature scheme.

### 5.1 Techniques for Improving the SPHINCS<sup>+</sup> Framework

The SPHINCS<sup>+</sup> framework provides the underlying architecture for modern quantum-resistant stateless hash-based signatures. Notable examples include the NIST standard SLH-DSA and its recent variants such as SPHINCS-\(\alpha\) and SPHINCS<sup>+</sup>C. We extend the hypertree structure that underlies the SPHINCS<sup>+</sup> framework by allowing trees of different heights to appear on different layers, and we plug highly optimized few-time signatures (called PORS+FP) based on the forced-pruning technique and generalized hash-based one-time signatures with chains of different lengths into the hypertree. These techniques lead to a larger design space, opening up the possibility for finer-grained trade-offs.

**The FlexTree Hypertree.** We further extend the hypertree structure of SPHINCS<sup>+</sup> and its variants by allowing the Merkle-like trees in different layers to have different heights. Let \(h > 0\) be the total height and \(d\) be the number of layers such that \(h = h_0 + \cdots + h_{d-1}\), where \(h_i > 0\) is the height of the trees in the \(i\)-th layer of the extended hypertree. For a given \(h\), we show that in essence there is a unique choice of \((h_0, \cdots, h_{d-1})\) that optimizes the performance.

**One-time Signatures.** We generalize the one-time signatures based on hash chains with chains of different lengths, and the resulting design is called *inhomogeneous* hash-chain-based one-time signatures. In particular, we propose an *inhomogeneous* hash-chain-based one-time signature scheme based on \(\mathrm{WOTS}^{C}\) Simply plugging the inhomogeneous one-time signatures into SPHINCS<sup>+</sup> and its variants leads to size and signing and verification speed improvements.

**Few-time Signatures.** We explore using forced pruning in the few-time signature scheme used by state-less hash-based signature schemes to reduce the overall signature size. Prior work suggested similar ideas, but claimed that the improvement from forced pruning was small. We revisit this conclusion by performing a detailed theoretical analysis of forced pruning along with a more thorough exploration of its benefits. We show that forced-pruning can improve upon state-of-the-art stateless hash-based signature in all respects.

<!-- PDF page 64 -->

### 5.2 Advantages and Limitations

The advantages and limitations of FlexTree can be summarized as follows. It is widely regarded as one of the most conservative designs among post-quantum signature schemes, but it comes with inefficiencies in signature size and signing speed. Below, we examine its advantages and limitations in greater detail.

**Minimal Security Assumptions.** Unlike other post-quantum cryptographic schemes, including both signature and public-key encryption designs, FlexTree does not rely on any newly introduced intractability assumption. Its security is based solely on well-studied assumptions regarding the underlying hash function. While any practical signature scheme supporting arbitrary-length input requires a secure hash function, FlexTree offers an added layer of robustness: even a collision attack on the hash function does not compromise its security. This is a notable advantage in light of successful collision attacks against algorithms such as MD5 and SHA-1, especially considering that second-preimage resistance remains unbroken for MD5. Furthermore, the cryptographic community has developed a solid understanding of (exact) hash-function security, particularly following the recent SHA3 competition. This stands in contrast to the relatively novel mathematical problems employed in other branches of post-quantum cryptography. Although some of those problems have been known for a long time, accurately estimating the hardness of solving concrete instances remains far less mature.

**Small key sizes.** An additional advantage of FlexTree lies in its compact key sizes, particularly that of the public key. In many practical applications, certificates or certificate chains are routinely exchanged. The small public key size of FlexTree thus translates into tangible savings in bandwidth and storage in such deployment scenarios.

**Signature size and speed.** The primary drawback of FlexTree lies in its signing speed and signature size: it is not designed to compete as the fastest or most compact signature scheme. Nevertheless, the framework offers a wide range of possible trade-offs, allowing parameters to be adjusted as long as at least one of the two limitations – higher signing cost or larger signatures – can be accommodated. Moreover, FlexTree is fairly efficient in signature verification, a feature that makes it well-suited for application scenarios such as secure software updates, where verification performance is often more critical than signing speed.

<!-- PDF page 65 -->

## Bibliography

[1] NICCS. Call for Proposals for the Next-generation Public-Key Cryptographic Algorithms, 2025. `https://www.niccs.org.cn/niccs/Notice/pc/content/content_1975896137741635584.html`.

[2] Zhen Qin and Siwei Sun. Extending the SPHINCS<sup>+</sup> framework: Varying the tree heights and chain lengths. Cryptology ePrint Archive, Paper 2025/2236, 2025. `https://eprint.iacr.org/2025/2236`.

[3] Andreas Hülsing, Mikhail A. Kudinov, Eyal Ronen, and Eylon Yogev. SPHINCS+C: compressing SPHINCS+ with (almost) no cost. In *44th IEEE Symposium on Security and Privacy, SP 2023, San Francisco, CA, USA, May 21-25, 2023*, pages 1435–1453. IEEE, 2023.

[4] Mehdi Abri and Jonathan Katz. Shorter hash-based signatures using forced pruning. CRYPTO 2026. `https://eprint.iacr.org/2025/2069`.

[5] Ray A. Perlner, John Kelsey, and David A. Cooper. Breaking category five SPHINCS<sup>+</sup> with SHA-256. In Jung Hee Cheon and Thomas Johansson, editors, *Post-Quantum Cryptography - 13th International Workshop, PQCrypto 2022, Virtual Event, September 28-30, 2022, Proceedings*, volume 13512 of *Lecture Notes in Computer Science*, pages 501–522. Springer, 2022.

[6] NIST. Stateless Hash-Based Digital Signature Standard. Federal Information Processing Standards Publication, FIPS 205, 2024. `https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf`.

[7] Kaiyi Zhang, Hongrui Cui, and Yu Yu. Revisiting the Constant-Sum Winternitz One-Time Signature with Applications to SPHINCS<sup>+</sup> and XMSS. In Helena Handschuh and Anna Lysyanskaya, editors, *Advances in Cryptology - CRYPTO 2023 - 43rd Annual International Cryptology Conference, CRYPTO 2023, Santa Barbara, CA, USA, August 20-24, 2023, Proceedings, Part V*, volume 14085 of *Lecture Notes in Computer Science*, pages 455–483. Springer, 2023.

[8] David McGrew, Michael Curcio, and Scott Fluhrer. Leighton-Micali Hash-Based Signatures. RFC 8554, 2019. `https://datatracker.ietf.org/doc/html/rfc8554`.

[9] Jean-Philippe Aumasson and Guillaume Endignoux. Clarifying the subset-resilience problem. IACR ePrint 2017/909, 2017. `http://eprint.iacr.org/2017/909`.

[10] Jean-Philippe Aumasson and Guillaume Endignoux. Improving stateless hash-based signatures. In Nigel P. Smart, editor, *Topics in Cryptology - CT-RSA 2018 - The

<!-- PDF page 66 -->

*Cryptographers’ Track at the RSA Conference 2018, San Francisco, CA, USA, April 16-20, 2018, Proceedings*, volume 10808 of *Lecture Notes in Computer Science*, pages 219–242. Springer, 2018.

[11] Daniel J. Bernstein, Andreas Hülsing, Stefan Kölbl, Ruben Niederhagen, Joost Rijneveld, and Peter Schwabe. The sphincs+ signature framework. In *Proceedings of the 2019 ACM SIGSAC Conference on Computer and Communications Security*, CCS ’19, page 2129–2146, New York, NY, USA, 2019. Association for Computing Machinery.
