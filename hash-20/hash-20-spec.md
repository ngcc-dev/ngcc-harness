<!-- PDF page 1 -->

# Mozi Hash function

Submission to ICCS NGCC

Wenquan Bi, Patrick Derbez, Xiaoyang Dong<sup>∗</sup>, Pierre-Alain Fouque, Keting Jia, Lingyue Qin, André Schrottenloher, Liyuan Tang, Boxin Zhao

<sup>∗</sup>Corresponding submitter: Xiaoyang Dong
Tsinghua University, Beijing, P.R.China
xiaoyangdong@tsinghua.edu.cn

Tsinghua University, Beijing, P.R.China
Zhongguancun Laboratory, Beijing, P.R.China
Univ Rennes, Inria, CNRS, IRISA, Rennes, France

June 25, 2026

<!-- PDF page 2 -->

## Contents

1 Introduction 3

2 Specification 3

2.1 Notations 3

2.2 Parameters 3

2.3 Sponge function and Feed-forward Sponge 4

2.4 The Permutations 6

2.4.1 Specification of S-box 7

2.4.2 Specification of MixColumn 7

2.4.3 Specification of ShiftRow 9

2.4.4 Specification of AddConstant 10

3 Security Claims 11

4 Security Analysis 11

4.1 Theoretical Security Analysis 11

4.2 Practical Security Analysis 11

4.3 Basic Properties 11

4.3.1 Differential and Linear Analysis 12

4.3.2 Meet-in-the-middle Attack 12

4.4 Quantum Analysis 13

4.5 Randomness Analysis 14

4.6 Resistance to Length Extension Attacks 14

5 Features 15

6 Design Rationale 15

6.1 Choice of the S-box Operation 15

6.2 Choice of Mixcolumn Operation 16

6.3 Choice of ShiftRow Operation 16

7 Implementation 17

7.1 Bit-Slice and Parallel Implementation 17

7.1.1 S-boxes 17

7.1.2 MixColumns 18

7.1.3 ShiftRows 18

7.2 SIMD Accelerated Implementation 18

7.3 Resource-constrained Implementation 19

7.4 Software Implementation Performance 19

7.5 Hardware 20

A Table 23

B Randomness Analysis Result 23

<!-- PDF page 3 -->

## 1 Introduction

Mozi, often known as the an eminence ancient Chinese inventor, is a family of hash functions based on the 2048-bit permutation. It is designed to achieve a balance between hardware cost and software efficiency, while providing clear lower bounds for differential/linear active Sboxes and facilitating a clear understanding of the security against various attacks. Mozi works in two modes of operations, *i.e.*, the Sponge function [4] and the feed-forward Sponge [11, 17].

## 2 Specification

### 2.1 Notations

- \(a/b\): number of rounds of the permutation, \(a = 20\) and \(b = 24\)
- \(r\): size of rate or outer part in bit
- \(c\): size of capacity or inner part in bit
- \(h\): sizes of the digest in bits
- \(\mathrm{MSB}_s(x)\): the most significant \(s\) bits of \(x\)
- \(\mathrm{LSB}_s(x)\): the least significant \(s\) bits of \(x\)

### 2.2 Parameters

Mozi is a family of hash functions, which has 4 variants with digest bitsize \(h\)=384, 512, 768, and 1024 bits, denoted as (Mozi-384, Mozi-512, Mozi-768, and Mozi-1024). Besides, two extendable output functions (XOFs) to produce hash outputs of arbitrary length are defined as Mozi-384-Xof and Mozi-512-Xof.

- For Mozi-384 and Mozi-512, the hash functions are built on the Sponge function [4], which is defined as \(\mathtt{SPONGE}_{h,r,a}(M, \ell)\) parameterized by the digest length \(h\), the rate \(r\), the number of rounds \(a\) of the permutation \(p^a\) (\(p\) is a single round of the permutation), the input message \(M\) and output bitsize \(\ell\) (if \(h \neq 0\), \(\ell = h\)). \(\mathtt{SPONGE}_{h,r,a}(M, \ell)\) maps an input message \(M\) of arbitrary length to a fixed-length hash output \(T\):

  \[
  \mathtt{SPONGE}_{h,r,a}(M, \ell) = T, \text{ where } \lvert T \rvert = h \text{ bits.} \tag{1}
  \]

- For Mozi-768 and Mozi-1024, the hash functions are built on the feed-forward Sponge function [11], which is defined as \(\mathtt{F\text{-}SPONGE}_{h,r,b}(M)\) parameterized by the digest length \(h\), the rate \(r\), the number of rounds \(b\) of the permutation \(p^b\) (\(p\) is a single round of the permutation), the input message \(M\). \(\mathtt{F\text{-}SPONGE}_{h,r,b}(M)\) maps an input message \(M\) of bitsize smaller than \(2^{64}\) to a fixed-length hash output \(T\):

  \[
  \mathtt{F\text{-}SPONGE}_{h,r,b}(M) = T, \text{ where } \lvert T \rvert = h \text{ bits.} \tag{2}
  \]

<!-- PDF page 4 -->

- For Mozi-384-Xof and Mozi-512-Xof, the sponge function \(\mathtt{SPONGE}_{h,r,a}(M, \ell)\) is applied with \(h = 0\). The output is of arbitrary bitsize \(\ell\).

  \[
  \mathtt{SPONGE}_{0,r,a}(M, \ell) = T, \text{ where } \lvert T \rvert = \ell \text{ bits.} \tag{3}
  \]

Table 1 summarizes the recommended instances for hash functions and and XOF with specified parameters.

**Table 1:** Parameters for recommended hashing functions and XOFs

| Name | Algorithm | Bit size of / digest (\(h\)) | Bit size of / capacity(\(c\)) | Bit size of / rate (\(r\)) | state | Rounds |
| --- | --- | --- | --- | --- | --- | --- |
| Mozi-384 | \(\mathtt{SPONGE}_{384,1280,20}(M, \ell)\) | 384 | 768 | 1280 | 2048 | 20 |
| Mozi-512 | \(\mathtt{SPONGE}_{512,1024,20}(M, \ell)\) | 512 | 1024 | 1024 | 2048 | 20 |
| Mozi-768 | \(\mathtt{F\text{-}SPONGE}_{768,1216,24}(M)\) | 768 | 832 | 1216 | 2048 | 24 |
| Mozi-1024 | \(\mathtt{F\text{-}SPONGE}_{1024,960,24}(M)\) | 1024 | 1088 | 960 | 2048 | 24 |
| Mozi-384-XOF | \(\mathtt{SPONGE}_{0,1280,20}(M, \ell)\) | arbitrary | 768 | 1280 | 2048 | 20 |
| Mozi-512-XOF | \(\mathtt{SPONGE}_{0,1024,20}(M, \ell)\) | arbitrary | 1024 | 1024 | 2048 | 20 |

### 2.3 Sponge function and Feed-forward Sponge

**Figure 1:** Sponge function

> **[Figure description]** Sponge construction diagram (Figure 1), drawn left to right with two horizontal wires: an upper wire for the rate part (slash labelled \(r\)) and a lower wire for the capacity part (slash labelled \(c\)). Inputs at the left: \(0^r\) on the upper wire, \(0^c\) on the lower wire.
>
> Absorbing phase:
>
> 1. Upper wire (\(r\)) from \(0^r\) enters an \(\oplus\) node; the message block \(M_1\) comes from above by a downward arrow into this \(\oplus\); the result enters the first grey box \(p^a\) (upper input). The lower wire (\(c\)) from \(0^c\) enters the same box \(p^a\) directly (lower input).
> 2. The \(r\)-output of the first \(p^a\) goes to an \(\oplus\) node with \(M_2\) entering from above, then into the second \(p^a\); the \(c\)-output of the first \(p^a\) goes straight into the second \(p^a\). Each of these wires carries a slash labelled \(r\) or \(c\).
> 3. The two outputs of the second \(p^a\) continue to the right as two arrows (no \(\oplus\)) and end; then "..." is printed.
> 4. After the "...", the \(r\)-wire enters an \(\oplus\) node with \(M_s\) from above, then the \(p^a\) box; the \(c\)-wire enters the same box directly (slashes \(r\), \(c\) on the input wires).
>
> A dashed vertical line immediately to the right of this \(p^a\) box separates absorbing (left) from squeezing (right).
>
> Squeezing phase:
>
> 1. The \(r\)-output of the \(M_s\) box (slash \(r\)) crosses the dashed line and continues into the next box \(p^a\); at the point just right of the dashed line a branch goes straight up to a horizontal output line at the top. The \(c\)-output (slash \(c\)) goes directly into that next \(p^a\).
> 2. The \(r\)-output of that \(p^a\) (slash \(r\)) goes on into a third \(p^a\) box, and at the point between the two boxes a second branch goes up to the same top line. The \(c\)-output (slash \(c\)) goes directly into the third \(p^a\).
> 3. The \(r\)-output of the third \(p^a\) (slash \(r\)) is tapped by a third branch going up to the top line and also continues right as an arrow; the \(c\)-output (slash \(c\)) continues right as an arrow; "..." is printed after them.
> 4. The top line collects the three \(r\)-taps, runs to the right and ends in an arrow labelled \(\mathrm{Trunc}_\ell\) leading to the output \(T\).
>
> Box labels: all five boxes are grey and labelled \(p^a\). No \(\oplus\) appears in the squeezing phase.

**Sponge function \(\mathtt{SPONGE}_{h,r,a}(M, \ell)\).** The Sponge structure is given in Figure 1 and \(\mathtt{SPONGE}_{h,r,a}(M, \ell)\) is specified in Algorithm 1.

<!-- PDF page 5 -->

**Algorithm 1** The Sponge function \(\mathtt{SPONGE}_{h,r,a}(M, \ell)\)

**Input:** Message \(M \in \{0,1\}^*\), output bitsize \(\ell \le h\) or arbitrary if \(h = 0\) \
**Output:** Digest \(T \in \{0,1\}^{\ell}\) \
`/* Initialization */` \
1: \(\mathcal{I} \leftarrow 0^{2048}\) \
`/* Absorbing */` \
2: \(M_1, ..., M_s \leftarrow M \Vert 1 \Vert 0^*\), where the bitsize of \(M_i\) \((1 \le i \le s)\) is \(r\) bits \
3: **for** \(i = 1\) **to** \(s\) **do** \
4: &emsp;\(\mathcal{I} \leftarrow p^a(\mathcal{I} \oplus (M_i \Vert 0^{2048-r}))\) \
`/* Squeezing */` \
5: \(\lambda \leftarrow \lfloor \frac{\ell}{r} \rfloor\) \
6: \(Z \leftarrow \mathrm{MSB}_r(\mathcal{I})\) \
7: **for** \(i = 1\) **to** \(\lambda\) **do** \
8: &emsp;\(\mathcal{I} \leftarrow p^a(\mathcal{I})\) \
9: &emsp;\(Z \leftarrow Z \Vert \mathrm{MSB}_r(\mathcal{I})\) \
10: **return** \(T = MSB_{\ell}(Z)\)

**Feed-forward Sponge Function \(\mathtt{F\text{-}SPONGE}_{h,r,b}(M)\).** The feed-forward sponge construction [17, 11] is given in Figure 2, and \(\mathtt{F\text{-}SPONGE}_{1024,960,24}(M)\) is specified in Algorithm 2.

**Figure 2:** Feed-forward Sponge function

> **[Figure description]** Feed-forward sponge diagram (Figure 2), drawn left to right with an upper \(r\)-wire and a lower \(c\)-wire; there are four grey boxes labelled \(p^b\) (for \(M_1\), \(M_2\), then "...", then \(M_{s-1}\), \(M_s\)). Inputs at the left: \(0^r\) on the upper wire (slash labelled \(r\)) and \(0^c\) on the lower wire (slash labelled \(c \ge h\) below it).
>
> Box 1 (\(M_1\)):
>
> 1. Upper wire: \(\oplus\) node with \(M_1\) entering from above by a downward arrow, then into the upper input of \(p^b\).
> 2. Lower wire: goes directly into the lower input of \(p^b\). Just before the box, a branch from this wire goes down, runs along the bottom of the box, and comes up to an \(\oplus\) node on the lower wire right after the box (feed-forward).
> 3. The lower output of \(p^b\) goes into that \(\oplus\) node (the feed-forward arrow enters it from below); the \(\oplus\) output (slash \(c\)) continues right.
> 4. The upper (\(r\)) output of the box (slash \(r\)) continues right to the \(\oplus\) node of box 2.
>
> Box 2 (\(M_2\)): identical structure. Upper wire: \(\oplus\) with \(M_2\) from above, then \(p^b\). Lower wire: the \(c\) output of box 1 after its \(\oplus\) enters \(p^b\) and also a feed-forward branch under the box to an \(\oplus\) after the box. The upper output of box 2 goes right as an arrow with no \(\oplus\) and ends; the lower output (after its feed-forward \(\oplus\)) goes right as an arrow and ends; then "..." is printed.
>
> Box \(s-1\) (\(M_{s-1}\)): upper wire (slash \(r\)) \(\oplus\) with \(M_{s-1}\) from above, then \(p^b\); lower wire (slash \(c\)) into \(p^b\) with a feed-forward branch under the box to an \(\oplus\) after the box. Its upper output (slash \(r\)) goes right to the \(\oplus\) node of the last box.
>
> Box \(s\) (\(M_s\)): upper wire: \(\oplus\) with \(M_s\) from above, then \(p^b\); the upper output of this last box has no arrow. Lower wire: the output of box \(s-1\)'s feed-forward \(\oplus\) (slash \(c\)) goes to a further \(\oplus\) node, into which a constant \(1\) (label "1" below the figure) enters by an upward arrow from below; the result enters the lower input of \(p^b\), and a feed-forward branch from this point goes under the box to an \(\oplus\) node on the lower output. The lower output of that \(\oplus\) continues right as an arrow labelled \(\mathrm{LSB}_h\) leading to the output \(T\).
>
> Feed-forward is applied to the lower (\(c\)) wire only; the upper (\(r\)) output is never fed forward.

<!-- PDF page 6 -->

**Algorithm 2** The feed-forward Sponge function \(\mathtt{F\text{-}SPONGE}_{h,r,b}(M)\)

**Input:** Message \(M \in \{0,1\}^*\) \
**Output:** Digest \(T \in \{0,1\}^h\) \
`/* Initialization */` \
1: \(\mathcal{I} \leftarrow 0^{2048}\) \
`/* Absorbing */` \
2: \(M_1, ..., M_s \leftarrow M \Vert 1 \Vert 0^*\), where the bitsize of \(M_i\) \((1 \le i \le s)\) is \(r\) bits \
3: **for** \(i = 1\) **to** \(s\) **do** \
4: &emsp;**if** \(i \neq s\) **then** \
5: &emsp;&emsp;\(\mathcal{I} \leftarrow \mathcal{I} \oplus (M_i \Vert 0^c)\) \
6: &emsp;**else** \
7: &emsp;&emsp;\(\mathcal{I} \leftarrow \mathcal{I} \oplus (M_i \Vert 0^{c-1} \Vert 1)\) \
8: &emsp;\(\mathcal{I} \leftarrow (0^r \Vert \mathrm{LSB}_c(\mathcal{I})) \oplus p^b(\mathcal{I})\) \
`/* Squeezing */` \
9: \(T \leftarrow \mathrm{LSB}_h(\mathcal{I})\) \
10: **return** \(T\)

### 2.4 The Permutations

**Figure 3:** Parts of the State Array

> **[Figure description]** A 3D block of cubes labelled "state": 4 cells along the x axis, 4 cells along the y axis and 8 cells along the z axis (depth). Axes drawn at the top left: \(x\) pointing right, \(y\) pointing down, \(z\) pointing diagonally up and back (dashed arrow).

The main component of Mozi is the 2048-bit permutation \(p^a\) or \(p^b\). The permutation operates on a state \(\mathcal{I}\) that is a three-dimensional array of elements of GF(2), namely \(\mathcal{I}[4][4][128]\). The expression \(\mathcal{I}[x, y, z]\), with \(0 \le x, y \le 3\) and \(0 \le z \le 127\), denotes the bit in position \((x, y, z)\). The state array is illustrated in Fig. 3 for the case \(0 \le z \le 7\).

The state bits are indexed in a column-wise lane order. More precisely, for

<!-- PDF page 7 -->

an external bit index \(i\), the corresponding state bit is \(\mathcal{I}[x, y, z]\), where

\[
i = (4x + y) \cdot 128 + z, \qquad 0 \le x, y \le 3, \quad 0 \le z \le 127.
\]

This ordering is used when the rate part of the state is filled during absorbing and read during squeezing.

The permutation \(p^a\) denotes that \(a\) round functions \(p\) are applied. Each round \(p\) applies four operations in sequence: the **S-box**, **MixColumn**, **ShiftRow** and **AddConstant**. The specifications of these operations are provided below.

**Algorithm 3** The Permutation \(p^a\)

**Input:** State \(\mathcal{I}\), number of rounds \(a\) \
**Output:** State \(\mathcal{I}\) \
1: \(A \leftarrow \mathcal{I}\) \
2: **for** \(i = 0\) **to** \(a - 1\) **do** \
&emsp;`/* S-box */` \
3: &emsp;**for** \(y = 0\) **to** \(3\) **do** \
4: &emsp;&emsp;\(B[3, y] \leftarrow (A[3, y] \& A[2, y]) \oplus A[1, y]\) \
5: &emsp;&emsp;\(B[1, y] \leftarrow (A[2, y] \mid A[1, y]) \oplus A[0, y]\) \
6: &emsp;&emsp;\(B[0, y] \leftarrow (B[3, y] \& A[0, y]) \oplus A[3, y]\) \
7: &emsp;&emsp;\(B[2, y] \leftarrow (B[1, y] \& A[3, y]) \oplus A[2, y]\) \
&emsp;`/* MixColumn */` \
8: &emsp;\(C \leftarrow \mathrm{MDS}(B)\) \
&emsp;`/* ShiftRow */` \
9: &emsp;**for** \(x = 0\) **to** \(3\) **do** \
10: &emsp;&emsp;**for** \(y = 0\) **to** \(3\) **do** \
11: &emsp;&emsp;&emsp;\(D[x, y] \leftarrow \mathrm{RotR}(C[x, y], \rho_y^i)\) \
&emsp;`/* AddConstant */` \
12: &emsp;\(A \leftarrow D \oplus RC[i]\) \
13: \(\mathcal{I} \leftarrow A\) \
14: **return** \(\mathcal{I}\)

#### 2.4.1 Specification of S-box

Fig. 4 shows both the S-box illustration and its bitslice implementation for Mozi's S-box. At this step, the four highlighted bits form a row, which is taken as the input to a 4-bit S-box, and the process can be formally described as follows:

\[
B[\cdot, y, z] = \mathrm{SB}(A[\cdot, y, z])
\]

The lookup table of Mozi's S-box is shown in Table 2.

#### 2.4.2 Specification of MixColumn

At this step, each row is regarded as a variable over \(\mathbb{F}_2^4\). For every slice, the MixColumn operation is performed by left-multiplying with an MDS matrix \(M\), as illustrated in Fig. 6. Specifically, we have

<!-- PDF page 8 -->

**Figure 4:** Illustration of S-box

> **[Figure description]** Left: the 3D state block (4 cells in \(x\), 4 in \(y\), 8 in \(z\)) with the top row of the front slice (four cells, \(y = 0\)) highlighted in green. Right: bitslice circuit of the S-box. A green row of four cells (input row, columns 0, 1, 2, 3 from left to right) is at the top and a green row of four cells (output row, columns 0 to 3) at the bottom. Each column has a vertical wire from its input cell to its output cell. Four gates are drawn, from top to bottom: an AND gate (at the right, column 3), an OR gate (column 1), an AND gate (column 0) and an AND gate (far left); there are four \(\oplus\) nodes (small circles with a plus) and a cross mark at the bottom left. Connections as drawn:
>
> 1. A horizontal bus just below the input row runs from the column 3 wire to a vertical line at the far left (left of column 0), which runs down the whole circuit and ends at the cross mark under the lowest AND gate.
> 2. Top AND gate (column 3): one input from the column 3 wire (via the bus), the other input from a horizontal branch off the column 2 wire. Its output runs down the column 3 side to a horizontal line that goes left into the \(\oplus\) node on the column 1 wire.
> 3. OR gate (column 1): inputs from the column 1 wire (just below that \(\oplus\) node) and from a horizontal branch off the column 2 wire. Its output runs down the column 1 wire to a horizontal line going left into the \(\oplus\) node on the column 0 wire.
> 4. Second AND gate (column 0): inputs from the column 0 wire (just below that \(\oplus\) node) and from a horizontal line coming from the column 3 wire. Its output runs down the column 0 wire to the \(\oplus\) node on the column 0 wire, into which the far-left vertical line (the column 3 value) is also joined by a horizontal line.
> 5. Lowest AND gate (far left): inputs from the far-left vertical line (column 3 value) and from a horizontal line coming from the column 1 wire. Its output runs down to the cross mark and a horizontal line from there goes right into the \(\oplus\) node on the column 2 wire, just above the output row.
> 6. Wires of columns 0, 1, 2, 3 end in the four cells of the output row.
>
> The exact attachment of each gate input to a wire before or after an \(\oplus\) node is not fully resolvable from the drawing; the logic is the four assignments of lines 4 to 7 of Algorithm 3. No text labels inside the circuit.

**Table 2:** The lookup table of S-box

| \(x\) | 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 | 11 | 12 | 13 | 14 | 15 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| \(\mathrm{SB}(x)\) | 0 | 8 | 6 | 13 | 5 | 15 | 7 | 12 | 4 | 14 | 2 | 3 | 9 | 1 | 11 | 10 |

\[
\begin{bmatrix} C[\cdot, 0, z] \\ C[\cdot, 1, z] \\ C[\cdot, 2, z] \\ C[\cdot, 3, z] \end{bmatrix} = M \cdot \begin{bmatrix} B[\cdot, 0, z] \\ B[\cdot, 1, z] \\ B[\cdot, 2, z] \\ B[\cdot, 3, z] \end{bmatrix} .
\]

We used the MDS matrix over GF(\(2^4\)) from [9] which is also used in [6], where the modulus polynomial is \(x^4 + x + 1\). The MDS matrix is as follows:

\[
M \cdot \begin{bmatrix} a \\ b \\ c \\ d \end{bmatrix} = \begin{bmatrix} \alpha^2(a) \oplus \alpha^2(b) \oplus \alpha(b) \oplus c \oplus d \\ a \oplus \alpha(b) \oplus b \oplus \alpha^2(c) \oplus c \oplus \alpha^2(d) \oplus \alpha(d) \oplus d \\ a \oplus b \oplus \alpha^2(c) \oplus \alpha^2(d) \oplus \alpha(d) \\ \alpha^2(a) \oplus a \oplus \alpha^2(b) \oplus \alpha(b) \oplus b \oplus c \oplus \alpha(d) \oplus d \end{bmatrix}
\]

where \(\alpha\) transforms the four bits \(x_0, ..., x_3\) of each nibble by the following multiplication

\[
\begin{bmatrix} 0 & 1 & 0 & 0 \\ 0 & 0 & 1 & 0 \\ 0 & 0 & 0 & 1 \\ 1 & 1 & 0 & 0 \end{bmatrix} \cdot \begin{bmatrix} x_0 \\ x_1 \\ x_2 \\ x_3 \end{bmatrix}
\]

The transformation can be implemented efficiently as depicted on Fig. 5 which is original from [9]. There are 38 XOR operations for this MDS layer. The MDS operation is given formally in Algorithm 4.

<!-- PDF page 9 -->

**Figure 5:** MDS matrix from [9] and [6]

> **[Figure description]** Circuit with four vertical wires, labelled \(a\), \(b\), \(c\), \(d\) (left to right) at the top (inputs, arrows pointing downward) and \(a\), \(b\), \(c\), \(d\) at the bottom (outputs). Operations from top to bottom (a dot marks a tap, an arrow with a head pointing into a \(\oplus\) node marks the second operand):
>
> 1. \(\oplus\) node on the \(a\) wire, with a tap from the \(b\) wire (dot on \(b\)) entering from the right; \(\oplus\) node on the \(c\) wire, with a tap from the \(d\) wire (dot on \(d\)) entering from the right.
> 2. The \(b\) wire (from the dot above) passes through a box \(\alpha\) and then an \(\oplus\) node with a tap from the \(c\) wire (dot on \(c\), below the first \(\oplus\) of \(c\)) entering from the right. The \(d\) wire (from the dot above) passes through a box \(\alpha\) and then an \(\oplus\) node on the \(d\) wire, with a tap from the \(a\) wire (dot on \(a\), below the first \(\oplus\) of \(a\)) entering from the left, passing across (without joining) the \(b\) and \(c\) wires.
> 3. The \(a\) wire passes through a box \(\alpha^2\) and then an \(\oplus\) node with a tap from the \(b\) wire (dot on \(b\), below its second \(\oplus\)) entering from the right. The \(c\) wire passes through a box \(\alpha^2\) and then an \(\oplus\) node with a tap from the \(d\) wire (dot on \(d\), below its \(\oplus\)) entering from the right.
> 4. \(\oplus\) node on the \(b\) wire with a tap from the \(c\) wire (dot on \(c\), below its \(\oplus\) of step 3) entering from the right; \(\oplus\) node on the \(d\) wire with a tap from the \(a\) wire (dot on \(a\), below its \(\oplus\) of step 3) entering from the left, crossing the \(b\) and \(c\) wires without joining.
> 5. The four wires end in the outputs \(a\), \(b\), \(c\), \(d\).

**Figure 6:** Illustration of MixColumn

> **[Figure description]** The 3D state block (4 cells in x, 4 in y, 8 in z) with the four rows of the front slice colored differently: top row (y = 0) green, second row (y = 1) yellow, third row (y = 2) blue, bottom row (y = 3) red.

**Algorithm 4** MDS function \(\mathrm{MDS}(B)\)

**Input:** \(B\) \
**Output:** \(C\) \
1: **Function** \(\mathtt{MUL}(S = (x_0, x_1, x_2, x_3))\): \
2: &emsp;\(tmp \leftarrow x_3,\ x_3 \leftarrow x_2,\ x_2 \leftarrow x_1,\ x_1 \leftarrow x_0,\ x_0 \leftarrow tmp,\ x_1 \leftarrow x_1 \oplus x_0\); \
3: &emsp;**return** \((x_0, x_1, x_2, x_3)\); \
4: \((S_0, S_1, S_2, S_3) \leftarrow (B[0-3, 0], B[0-3, 1], B[0-3, 2], B[0-3, 3])\) \
5: \(S_2 \leftarrow S_2 \oplus S_3,\ S_0 \leftarrow S_0 \oplus S_1\); \
6: \(S_1 \leftarrow \mathtt{MUL}(S_1),\ S_3 \leftarrow \mathtt{MUL}(S_3)\); \
7: \(S_1 \leftarrow S_1 \oplus S_2,\ S_3 \leftarrow S_3 \oplus S_0\); \
8: \(S_0 \leftarrow \mathtt{MUL}(S_0),\ S_2 \leftarrow \mathtt{MUL}(S_2)\); \
9: \(S_0 \leftarrow \mathtt{MUL}(S_0),\ S_2 \leftarrow \mathtt{MUL}(S_2)\); \
10: \(S_2 \leftarrow S_2 \oplus S_3,\ S_0 \leftarrow S_0 \oplus S_1\); \
11: \(S_1 \leftarrow S_1 \oplus S_2,\ S_3 \leftarrow S_3 \oplus S_0\); \
12: \((C[0-3, 0], C[0-3, 1], C[0-3, 2], C[0-3, 3]) \leftarrow (S_0, S_1, S_2, S_3)\) \
13: **end**

#### 2.4.3 Specification of ShiftRow

Each row is moved along the \(z\) direction by several bits, which depends on the fixed SR constants in the round \(i\).

\[
D[x, y, z] = \mathrm{RotR}\bigl(C[x, y, z], \rho_y^i\bigr) = C[x, y, z - \rho_y^i \bmod 128], \ 0 \le x, y \le 3, \ 0 \le z \le 127. \tag{4}
\]

An example of SR constants in round \(i = 0\) is \(\rho_0^0 = 0,\ \rho_1^0 = 1,\ \rho_2^0 = 2,\ \rho_3^0 = 3\) is given in Fig. 7 below.

<!-- PDF page 10 -->

**Figure 7:** Illustration of ShiftRow

> **[Figure description]** Isometric 3D block with a front face of 4 rows by 1 column of cells and a depth of 8 layers (4 rows by 8 columns of cells visible on the side/top, extending back to the upper right). In the front column the top cell is shaded gray, and each of the four rows has a black dot on the right edge of its front cell. Row 0 (top): dot only, no arrow. Row 1: short arrow from its dot to a shaded gray cell 1 position back. Row 2: longer arrow from its dot to a shaded gray cell 2 positions back. Row 3 (bottom): the longest arrow from its dot to a shaded gray cell 3 positions back. This shows shifts of \(\rho_0^0 = 0\), \(\rho_1^0 = 1\), \(\rho_2^0 = 2\), \(\rho_3^0 = 3\) for rows \(y = 0, 1, 2, 3\). No text labels.

The round function employs different rotation constants depending on the round number \(i\) and \(0 \le y \le 3\), as shown in Table 3.

**Table 3:** Values of \(\rho_y^i\) used in round \(i\) (\(i \ge 0\)) of the permutation

|  | \(y=0\) | \(y=1\) | \(y=2\) | \(y=3\) |
| --- | --- | --- | --- | --- |
| \(i \bmod 4 = 0\) | 0 | 14 | 20 | 22 |
| \(i \bmod 4 = 1\) | 0 | 13 | 68 | 91 |
| \(i \bmod 4 = 2\) | 0 | 27 | 42 | 106 |
| \(i \bmod 4 = 3\) | 0 | 32 | 48 | 80 |

#### 2.4.4 Specification of AddConstant

In round \(i\), the round constant is added to the first byte of the last lane, namely the least significant byte of \(D[3,3]\) under the little-endian convention. That is, \(RC[i]\) is XORed to the LSB of \(D[3,3]\) in each round. The round constants are truncated from the value of \(\pi\) as one-byte word for each round. The details of round constants are in Table. 2.4.4.

| Round \(i\) | 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 | 11 | 12 | 13 | 14 | 15 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| \(RC[i]\) | 0x24 | 0x3F | 0x6A | 0x88 | 0x85 | 0xA3 | 0x08 | 0xD3 | 0x13 | 0x19 | 0x8A | 0x2E | 0x03 | 0x70 | 0x73 | 0x44 |
| Round \(i\) | 16 | 17 | 18 | 19 | 20 | 21 | 22 | 23 |  |  |  |  |  |  |  |  |
| \(RC[i]\) | 0xA4 | 0x09 | 0x38 | 0x22 | 0x29 | 0x9F | 0x31 | 0xD0 |  |  |  |  |  |  |  |  |

**Table 4:** Round constants derived from the hexadecimal digits of \(\pi\).

<!-- PDF page 11 -->

## 3 Security Claims

We provide our security claims for the different variants of Mozi in Table 5. Basically, for all versions of Mozi, we claim that it is hard to find a collision with substantially less than \(2^{h/2}\) hash evaluations, and hard to find a (second-)preimage with substantially less than \(2^{h}\) hash evaluations, where \(h\) denotes the digest size.

**Table 5:** Security claims for recommended parameters of Mozi. For second preimage security spre., security is considered for challenge messages with up to \(2^{64}\) blocks (after padding).

| Requirement | Security in bits / Mozi-384 | Security in bits / Mozi-512 | Security in bits / Mozi-768 | Security in bits / Mozi-1024 | Security in bits / Mozi-384-XOF | Security in bits / Mozi-512-XOF |
| --- | --- | --- | --- | --- | --- | --- |
| Collision | 192 | 256 | 384 | 512 | \(\min(384, \ell/2)\) | \(\min(512, \ell/2)\) |
| Preimage | 384 | 512 | 768 | 1024 | \(\min(384, \ell)\) | \(\min(512, \ell)\) |
| 2nd preimage | 384 | 512 | 768 | 1024 | \(\min(384, \ell)\) | \(\min(512, \ell)\) |

## 4 Security Analysis

### 4.1 Theoretical Security Analysis

The mode of operation of Mozi-384, Mozi-512, Mozi-384-XOF, and Mozi-512-XOF is based on the sponge methodology proposed by Bertoni et al. [4] and profits from the extensive literature on Sponges, particularly the results on its indifferentiability up to about \(2^{c/2}\) calls to the permutation or its inverse, where \(c\) is the capacity in bits [4].

The mode of operation of Mozi-768, Mozi-1024 is based on the feed-forward sponge methodology proposed by Guo et al. [11] and Sun et al. [17] with formal security proofs.

### 4.2 Practical Security Analysis

The practical security of Mozi is ultimately reduced to the security of the permutation it used. In terms of the primary differential cryptanalysis, Mozi have a sufficient number of active S-boxes to guarantee the security against differential cryptanalysis. In the following, we give some concrete analysis like meet-in-the-middle attacks targeting collision attacks and preimage attacks etc.

### 4.3 Basic Properties

In this section, we give some known properties of the S-box used in Mozi. Tab. 12 shows the differential probabilities corresponding to input and output differences. As can be seen in the table, the maximum differential probability of the S-box is \(2^{-2}\) and its differential branch number is 2. Tab. 13 shows the biases of the linear approximation defined by corresponding input and output

<!-- PDF page 12 -->

masks. The maximum linear probability of the S-box is \(2^{-2}\) and its linear branch number is 2.

Let \(x_0, x_1, x_2, x_3\) and \(y_0, y_1, y_2, y_3\) be the 4-bit input and output of the S-box, where \(x_0\) refers to the most significant bit of the S-box. Then the algebraic normal form (ANF) of the S-box is given by:

\[
\begin{aligned}
y_0 &= x_3 x_2 x_0 + x_1 x_0 + x_3 \\
y_1 &= x_2 x_1 + x_2 + x_1 + x_0 \\
y_2 &= x_3 x_0 + x_2 x_1 + x_1 \\
y_3 &= x_3 x_2 + x_1
\end{aligned}
\]

The algebraic degree of the S-box is 3.

#### 4.3.1 Differential and Linear Analysis

The design of Mozi permutation provides clear lower bounds for the number of differential/linear active Sboxes, and a clear understanding of the security against various attacks. In this section, we prove the minimum numbers of the differential/linear active Sboxes with the MILP models. The results are given in Table 6. Therefore, the probability of all 12-round differential characteristics is smaller than \(2^{-2} \times 1192 = 2^{-2384}\), which will invalid any collision attacks based on differential attacks.

**Table 6:** Minimum Numbers of Active Sbox for Different Rounds of Mozi Permutation

| Rounds | 7 | 8 | 9 | 10 | 11 | 12 |
| --- | --- | --- | --- | --- | --- | --- |
| Minimum Numbers of Active Sbox | 169 | 370 | 571 | 665 | 753 | 1192 |

#### 4.3.2 Meet-in-the-middle Attack

The Mozi permutation achieves full diffusion with 5 rounds, which guarantees that any bits non-linearly affects all bits after 5 rounds in the forward direction. According to Qin *et al.*'s MitM attack model on Sponge function [14] and the partial matching principle [15], the possible number of rounds for partial matching is (5-1)=4 rounds. The number of possible rounds for the initial structure is (5-1)=4 rounds. Then, the possible number of rounds used for the MitM attack is estimated as (5-1)+(5-1)+1=9 rounds for Mozi-384, Mozi-512, Mozi-384-XOF, and Mozi-512-XOF that based on the sponge, leaving a security margin of 20-9=11 rounds.

For Mozi-768, Mozi-1024 based on on the feed-forward sponge, we evaluate the security against MitM attack following a framework of splice-and-cut technique [15], which is also adopted by the self-evaluation of SKINNY [2] and

<!-- PDF page 13 -->

MIDORI [1]. The possible number of rounds for the partial matching [15] is estimated as (5-1)+(5-1)+1=9 rounds. The number of possible rounds for the initial structure is (5-1)=4 rounds. The splice-and-cut may extend the number of attack rounds up to the smaller number of full diffusion rounds minus one. Then, possible number of rounds used for MitM is 9+4+4=17 rounds, leaving a security margin of 24-17=7 rounds.

We search for MitM trails with the automatic tools of the meet-in-the-middle technique [14, 8]. We get a 7-round MitM trails for sponge-based constructions (i.e., Mozi-384, Mozi-512, Mozi-384-XOF, and Mozi-512-XOF), and 15-round MitM trails for feed-forward sponge based constructions (i.e., Mozi-768, Mozi-1024). The results are listed in Table 7.

**Table 7:** MitM trails

|  | Sponge | FF-Sponge |
| --- | --- | --- |
| Number of Rounds | 7 rounds | 15 rounds |

### 4.4 Quantum Analysis

Given a hash function with \(h\)-bit digest, the quantum preimage or 2nd preimage attacks should be not efficient than the Grover's algorithm [10], whose time complexities is \(2^{h/2}\). At CRYPTO 2022, Schrottenloher and Stevens Marc[16] proposed the quantum preimage attack by introducing the quantum MitM attack. The quantum attack leverages the valid MitM trails. However, as analyzed in Sect. 4.3.2, no MitM trails cover the full rounds of Mozi permutation. Therefore, there is no quantum MitM preimage attack on full Mozi.

The complexity of generic quantum collision-finding algorithms is highly dependent on the resources available to the adversary. Existing literature typically considers three scenarios, distinguished by the type and scale of memory and computing resources, each leading to different time–space tradeoffs.

- **Scenario 1.** Assuming a polynomial-size quantum computer with access to exponentially large quantum random access memory (qRAM), the BHT algorithm [5] achieves both time and qRAM complexity \(2^{h/3}\). While this setting yields optimal time complexity for generic quantum collision finding, the requirement for large-scale qRAM poses significant practical challenges.
- **Scenario 2.** In the absence of exponentially large quantum or classical memory, the quantum analogue of the parallel rho method [18, 3, 12] employs \(S\) quantum processors to achieve a time-space tradeoff of \(2^{h/2}/S\), making it suitable for memory-constrained settings with parallel quantum resources.

<!-- PDF page 14 -->

- **Scenario 3.** Allowing large classical memory while avoiding exponentially large qRAM, the CNS algorithm [7] finds collisions in time \(2^{2h/5}\) using \(2^{h/5}\) classical RAM, providing a balanced tradeoff between efficiency and resource availability.

Given a differential characteristic with probability of \(2^{-x}\), one could find a conforming pair with the Grover's algorithm in time \(2^{x/2}\). Therefore, to be not better than the above three quantum generic attacks, \(2^{x/2}\) should be larger than \(\max\{2^{h/3}, 2^{h/2}, 2^{2h/5}\}\), i.e., \(x > h\). According to the differential analysis of Sect. 4.3.1, the probability of all 12-round differential characteristics is smaller than \(2^{-2} \times 1192 = 2^{-2384}\), i.e., the smallest possible \(x\) is at least 2384 for 12-round differential trail, and \(2384 > h = 512\) or \(2384 > h = 1024\). Therefore, the full-round Mozi is security against any dedicated quantum collision attacks.

### 4.5 Randomness Analysis

We evaluate the randomness of the outputs using 15 statistical tests, including *MonoBitFrequencyTest*, *FrequencyWithinBlockTest*, *PokerTest*, *OverlappingTemplateMatchingTest*, *RunsTest*, *RunsDistributionTest*, *LongestRunOfOnesInABlockTest*, *BinaryDerivativeTest*, *AutocorrelationTest*, *MatrixRankTest*, *CumulativeTest*, *ApproximateEntropyTest*, *LinearComplexityTest*, *MaurerUniversalTest*, and *DiscreteFourierTransformTest*. For each test, the significance level is set to \(\alpha = 0.01\). A sequence is considered to pass a test if the corresponding \(p\)-value is greater than or equal to \(\alpha\). The detailed randomness analysis results are given in Section B.

Our experimental results show that, for all input types (random, high Hamming weight, and low Hamming weight), the outputs consistently satisfy this criterion across all tests. Consequently, the outputs are shown to pass all statistical randomness tests.

### 4.6 Resistance to Length Extension Attacks

Since we employ two hash constructions, namely the sponge and the feed-forward sponge structures, for different combinations of \(r\) and \(h\), we provide separate explanations for the resistance of each construction against length extension attacks.

1. `SPONGE`: For the sponge construction, resistance to length extension attacks relies on the fact that the inner part of the state remains hidden during the squeezing phase. In particular, only the outer part is released as output, while the \(c\)-bit inner part is never exposed to the adversary. As a result, the adversary cannot recover the full internal state, and thus cannot continue the computation to perform a length extension attack.
2. `F-SPONGE`: For the F-sponge construction, resistance to length extension attacks is ensured by a domain separation mechanism. As stated by [11], directly outputting the inner part may enable length-extension attacks. To

<!-- PDF page 15 -->

prevent this, when the last padded message block \(M_s\) is XORed into the outer part of the state, a constant \(\mathbb{1} = 0^{c-1} \Vert 1\) is simultaneously XORed into the inner part.

Therefore, Mozi is resistant to length extension attacks.

## 5 Features

The main feature of Mozi is the balance of the security, performance and implement cost.

**High security margin.** Mozi adopts the sponge construction and Feed-forward Sponge construction which have a lot of security research and rigorous security proofs. The permutation Mozi used also has rigorous security margin, *i.e.*, the limited active S-box numbers. Both of them enture the security of Mozi.

**Performance.** Mozi adopts the Feed-forward Sponge construction for larger digest versions and has a relatively large rate ratio compared to classical sponge construction, which makes it to absorb more messages and achieve a high through output. It also can be greatly optimized by the vector registers and SIMD instructions in the modern CPU.

**Flexibility** All operations of the permutation used by Mozi can be implemented in a bit-slice fashion and can be computed in parallel. This makes it flexible to make a balance in the performance and costs.

**Innovativeness** In this document, we provide Mozi family containing four versions of hash functions and two versions of extendable output functions(XOFs) based on Sponge and Feed-forward Sponge constructions. To support 1024 bits digest, there will be a very large state for popular hash mode constructions such as wide-pipe, sponge etc. To make the state smaller relatively, we choose the Feed-forward Sponge construction for 768 and 1024 bit digests, keeping a good performance and security at the same time. In the aspect of internal permutation, we design bit-slice and parallel friendly components in AES-like style to achieve strong security.

## 6 Design Rationale

### 6.1 Choice of the S-box Operation

Mozi adopts a 4-bit S-box, which is the most popular size in modern cryptographic algorithm design. We choose the S-box with the least operations in the algebraic normal form (ANF), *i.e.*, four xors operations plus three and operations and one or operation. The S-box is friendly in bit-slice implementations.

<!-- PDF page 16 -->

### 6.2 Choice of Mixcolumn Operation

The MDS matrix has the largest branch number to achieve optimal diffusion in the SPN constructions. We choose a lightweight MDS matrix which has fewer operations and shorter depths at the same time. 8 xors and 4 linear operations make it effcient in bit-sliced implementation.

### 6.3 Choice of ShiftRow Operation

To strike a balance between cryptographic security and implementation efficiency, the diffusion layer parameters of the proposed algorithm were designed using an automated search technique based on Mixed Integer Linear Programming (MILP). By constructing a precise mathematical model for differential propagation, we systematically evaluated and identified the optimal diffusion layer parameters within a vast parameter space.

**State Definition and Truncated Model.** The internal state of the algorithm is defined as a \(4 \times 4 \times 128\) three-dimensional structure. To effectively manage the solving complexity of the model while accurately characterizing the differential propagation during the automated search, we employed a nibble-oriented truncated differential analysis method. The model constrains and tracks the state variables over a truncated form of \(4 \times 128\) nibbles.

**Search Strategy and Evaluation Criteria.** The parameter search and determination process was conducted in two progressive phases: **Fast Diffusion Screening** and **Differential Bound Optimization**.

- **Phase I: Candidate Parameter Screening Based on Full Diffusion Criterion**
  The primary design objective of the diffusion layer is to achieve a rapid and thorough avalanche effect. To this end, we established a strict single-nibble difference diffusion constraint:
  - *Full Diffusion Condition:* For any non-zero differential input confined to a single nibble in the internal state, the difference must completely diffuse to all nibbles in the state space after 5 rounds of encryption (specifically, after the MixColumns operation in the 5th round).
  - By converting the above condition into linear constraints within the MILP model, the solver filtered a large number of candidate parameter sets that satisfy the “5-round full diffusion” property from the global parameter space, thereby constructing an initial candidate parameter pool.
- **Phase II: Optimal Parameter Determination Based on the Number of Active S-boxes**
  To provide sufficient security margins against differential cryptanalysis, it is imperative to ensure a high lower bound of active S-boxes after multiple

<!-- PDF page 17 -->

  encryption rounds. For the candidate parameter pool generated in Phase I, we performed the following optimization and selection:
  - *Long-Round Differential Bound Evaluation:* For each candidate parameter set, the MILP model was utilized to search for its minimum number of active S-boxes over 12 rounds of encryption.
  - *Parameter Selection Criterion:* Let \(N_{active}\) denote the minimum number of active S-boxes over 12 rounds. We first eliminated all parameter sets with \(N_{active} \le 1024\) to guarantee a baseline security bound. Among the remaining parameters satisfying \(N_{active} > 1024\), the set that achieves the global maximum value of \(N_{active}\) was selected as the final diffusion layer parameters.

Through the two-phase automated search strategy described above, the finalized diffusion layer parameters achieve both **highly efficient diffusion over a short number of rounds** and **robust security over a long number of rounds**. These parameters not only guarantee a complete state avalanche within 5 rounds but also provide an exceptionally high theoretical upper bound against differential attacks at 12 rounds, laying a solid structural foundation for the overall security of the algorithm.

## 7 Implementation

### 7.1 Bit-Slice and Parallel Implementation

Mozi is designed in a bit-slice and parallel fashion. All the operations in its permutation can be be implemented in parallel. In terms of state representation, Each of the four rows contains 128 S-boxes, which can be computed simultaneously. Similarly, operations could be performed in parallel for 128 Mixcolumns. The following functions are used in the bit-sliced implementation of Mozi.

#### 7.1.1 S-boxes

Let each \(x_i (0 \le i \le 3)\) denote a 128-bit word, the 4-bit S-box outputs \((y_0, y_1, y_2, y_3)\) are computed by inputs \((x_0, x_1, x_2, x_3)\) as follows:

1. \(y_3 = (x_3 \mathbin{\&} x_2) \oplus x_1,\)
2. \(y_1 = (x_2 \mid x_1) \oplus x_0,\)
3. \(y_0 = (y_3 \mathbin{\&} x_0) \oplus x_3,\)
4. \(y_2 = (y_1 \mathbin{\&} x_3) \oplus x_2.\)

If the vector registers and SIMD (Single Instruction Multiple Data) instructions are available, 128 Sboxes are computed in parallel. The Sboxes in other row could run concurrently with no mutual interference at the same time, \(128 \times 4 = 512\) Sboxes totally.

<!-- PDF page 18 -->

### 7.1.2 MixColumns

The bit-slice implementation of MixColumns which is found in [9] is the same as in [6] except the word length. The implementation is shown in Fig. 5 where the inputs/outputs \((a, b, c, d)\) are 128-bit words. The matrix multiplication can be implemented in parallel on each column of the state, so 128 MixColumns could be executed concurrently. The bit-slice implementation with C macro fashion is shown in Listing 1.

**Listing 1:** bit-slice MDS implementation

```c
#define MUL(x0, x1, x2, x3, tmp) {
    tmp = x3; x3 = x2; x2 = x1; x1 = x0; x0 = tmp; /* rotation */
    x1 ^= x0;                                      /* XOR */
}

#define MDS(x0, x1, x2, x3, x4, x5, x6, x7,
    x8, x9, xa, xb, xc, xd, xe, xf, tmp) {
    x8 ^= xc; x9 ^= xd; xa ^= xe; xb ^= xf; /* C ^= D */
    x0 ^= x4; x1 ^= x5; x2 ^= x6; x3 ^= x7; /* A ^= B */
    MUL(x4, x5, x6, x7, tmp);               /* B = MUL(B) */
    MUL(xc, xd, xe, xf, tmp);               /* D = MUL(D) */
    x4 ^= x8; x5 ^= x9; x6 ^= xa; x7 ^= xb; /* B ^= C */
    xc ^= x0; xd ^= x1; xe ^= x2; xf ^= x3; /* D ^= A */
    MUL(x0, x1, x2, x3, tmp);               /* A = MUL(A) */
    MUL(x0, x1, x2, x3, tmp);               /* A = MUL(A) */
    MUL(x8, x9, xa, xb, tmp);               /* C = MUL(C) */
    MUL(x8, x9, xa, xb, tmp);               /* C = MUL(C) */
    x8 ^= xc; x9 ^= xd; xa ^= xe; xb ^= xf; /* C ^= D */
    x0 ^= x4; x1 ^= x5; x2 ^= x6; x3 ^= x7; /* A ^= B */
    x4 ^= x8; x5 ^= x9; x6 ^= xa; x7 ^= xb; /* B ^= C */
    xc ^= x0; xd ^= x1; xe ^= x2; xf ^= x3; /* D ^= A */
}
```

### 7.1.3 ShiftRows

In ShiftRow operation, a 128-bit word is shifted circularly to the right by a fixed constant. These constants are shown in Table 3. The implementation of ShiftRow could be accelerated on modern computers with SIMD (Single Instruction Multiple Data) instructions, and the ShiftRows operation can be computed in parallel for 9 lanes with the function as follows:

\[
y_i = x_i \ggg c_i
\]

where \(c_i\) is a constant from Table 3.

### 7.2 SIMD Accelerated Implementation

Mozi is naturally suitable for SIMD acceleration due to its state representation. On mainstream 64-bit computers, a 128-bit word needs two 64-bit registers to

<!-- PDF page 19 -->

store, 128 S-boxes should be computed twice with general-purpose registers, while only one induces with vector registers. It is similar for MixColumns. The only operation need to be changed is the ShiftRows, the C macro code are listed as follows in Listing 2.

**Listing 2:** SSE implementation of the ShiftRow.

```c
static inline __m128i rotr128(__m128i x, int n) {
    __m128i shifted = _mm_srli_epi64(x, n);
    __m128i shift_left = _mm_slli_epi64(x, 64 - n);
    __m128i swapped = _mm_shuffle_epi32(shift_left, _MM_SHUFFLE(1, 0, 3,
        2));
    __m128i result = _mm_or_si128(shifted, swapped);
    return result;
}

static inline __m128i rot128bit(__m128i a, int count) {
    if (count > 64){
        count = count - 64;
        a = _mm_shuffle_epi32(a, _MM_SHUFFLE(1, 0, 3, 2));
    }
    return rotr128(a, count);
}
```

### 7.3 Resource-constrained Implementation

In resource-constrained environments, the situation is similar to SIMD implementation, since Mozi is designed in a bit-slice fashion. For example, on 32-bit processors, a 128-bit word is represented by four 32-bit words, the S-boxs and Mixcolumns are processed in parallel for these four words and have no interference with each other. The only part that requires extra processing is the shiftrow operation, while there is already much research such as [13] and not a very complex task.

### 7.4 Software Implementation Performance

We evaluate the software performance of Mozi on a server equipped with Intel(R) Xeon(R) Gold 6548N processors, with a maximum CPU frequency of 4.10 GHz. The operating system is Ubuntu 22.04 LTS. The implementation is single-threaded and compiled by GCC 11.4.0 with the `-O3` optimization option. Three instruction-set variants are tested: SSE, AVX2, and AVX-512. For comparison, we also evaluate SHA3-384 and SHA3-512 using the implementation from XKCP under the same platform and testing methodology.

For each parameter set, two types of messages are tested. The first test uses 1000-byte messages repeated 1,000,000 times (Table 8), and the second test uses 100 MB messages repeated 10 times (Table 9). Therefore, the total amount of processed data is 1000 MB in both tests. The average throughput is computed as the total number of processed bytes divided by the elapsed time.

<!-- PDF page 20 -->

**Table 8:** Software performance for 1000-byte messages on the Intel Xeon Gold 6548N platform. Throughput is given in MB/s.

| Algorithm | SSE | AVX2 | AVX-512 |
| --- | --- | --- | --- |
| Mozi-384 | 490.44 | 488.52 | 507.15 |
| Mozi-512 | 443.53 | 415.33 | 500.30 |
| Mozi-768 | 427.21 | 436.28 | 459.60 |
| Mozi-1024 | 332.78 | 323.54 | 372.12 |
| SHA3-384 | 274.12 | 291.66 | 402.72 |
| SHA3-512 | 201.00 | 207.07 | 290.51 |

**Table 9:** Software performance for 100 MB messages on the Intel Xeon Gold 6548N platform. Throughput is given in MB/s.

| Algorithm | SSE | AVX2 | AVX-512 |
| --- | --- | --- | --- |
| Mozi-384 | 577.74 | 583.80 | 598.76 |
| Mozi-512 | 478.36 | 448.78 | 540.27 |
| Mozi-768 | 476.75 | 470.53 | 535.17 |
| Mozi-1024 | 373.23 | 361.60 | 424.57 |
| SHA3-384 | 316.19 | 309.67 | 443.25 |
| SHA3-512 | 219.00 | 214.62 | 307.50 |

### 7.5 Hardware

We evaluate the ASIC performance of Mozi using Synopsys Design Compiler with the NanGate 15 nm and NanGate 45 nm standard-cell libraries. The sponge structure is used for Mozi-384 and Mozi-512, and the F-sponge structure is used for Mozi-768 and Mozi-1024. The throughput is calculated based on the corresponding rate and the number of cycles per message block. The results are shown in Tables 10 and 11.

## References

[1] Subhadeep Banik, Andrey Bogdanov, Takanori Isobe, Kyoji Shibutani, Harunaga Hiwatari, Toru Akishita, and Francesco Regazzoni. Midori: A block cipher for low energy. In *International Conference on the Theory and Application of Cryptology and Information Security*, pages 411–436. Springer, 2015.

[2] Christof Beierle, Jérémy Jean, Stefan Kölbl, Gregor Leander, Amir Moradi, Thomas Peyrin, Yu Sasaki, Pascal Sasdrich, and Siang Meng Sim. The skinny family of block ciphers and its low-latency variant mantis. In *Annual international cryptology conference*, pages 123–153. Springer, 2016.

[3] Daniel J Bernstein. Cost analysis of hash collisions: Will quantum computers make sharcs obsolete. *SHARCS*, 9:105, 2009.

<!-- PDF page 21 -->

**Table 10:** ASIC synthesis results of Mozi on the NanGate 15 nm library.

| Algorithm | Structure | Critical Path | Area | Cycles | Throughput |
| --- | --- | --- | --- | --- | --- |
| Mozi-384 | `SPONGE` | 89.94 ps | 13229.80 \(\mu\)m\(^2\) | 20 | 711.6 Gbps |
| Mozi-512 | `SPONGE` | 89.94 ps | 13229.80 \(\mu\)m\(^2\) | 20 | 569.3 Gbps |
| Mozi-768 | `F-SPONGE` | 95.57 ps | 16096.64 \(\mu\)m\(^2\) | 24 | 530.1 Gbps |
| Mozi-1024 | `F-SPONGE` | 95.57 ps | 16096.64 \(\mu\)m\(^2\) | 24 | 418.5 Gbps |

**Table 11:** ASIC synthesis results of Mozi on the NanGate 45 nm library.

| Algorithm | Structure | Critical Path | Area | Cycles | Throughput |
| --- | --- | --- | --- | --- | --- |
| Mozi-384 | `SPONGE` | 0.864 ns | 58207.72 \(\mu\)m\(^2\) | 20 | 74.09 Gbps |
| Mozi-512 | `SPONGE` | 0.864 ns | 58207.72 \(\mu\)m\(^2\) | 20 | 59.27 Gbps |
| Mozi-768 | `F-SPONGE` | 0.915 ns | 70503.30 \(\mu\)m\(^2\) | 24 | 55.36 Gbps |
| Mozi-1024 | `F-SPONGE` | 0.915 ns | 70503.30 \(\mu\)m\(^2\) | 24 | 43.71 Gbps |

[4] Guido Bertoni, Joan Daemen, Michaël Peeters, and Gilles Van Assche. Sponge functions. In *ECRYPT hash workshop*, volume 2007, 2007.

[5] Gilles Brassard, Peter Høyer, and Alain Tapp. Quantum cryptanalysis of hash and claw-free functions. In *LATIN 1998*, pages 163–169. Springer, 1998.

[6] Anne Canteaut, Sébastien Duval, Gaëtan Leurent, María Naya-Plasencia, Léo Perrin, Thomas Pornin, and André Schrottenloher. Saturnin: a suite of lightweight symmetric algorithms for post-quantum security. 2019.

[7] André Chailloux, María Naya-Plasencia, and André Schrottenloher. An efficient quantum collision search algorithm and implications on symmetric cryptography. In *ASIACRYPT 2017*, volume 10625, pages 211–240. Springer, 2017.

[8] Xiaoyang Dong, Jialiang Hua, Siwei Sun, Zheng Li, Xiaoyun Wang, and Lei Hu. Meet-in-the-middle attacks revisited: Key-recovery, collision, and preimage attacks. In *Annual International Cryptology Conference*, pages 278–308. Springer, 2021.

[9] Sébastien Duval and Gaëtan Leurent. MDS matrices with lightweight circuits. In *IACR Transactions on Symmetric Cryptology*, pages 48–78. Springer, 2018.

[10] Lov K Grover. A fast quantum mechanical algorithm for database search. In *Proceedings of the twenty-eighth annual ACM symposium on Theory of computing*, pages 212–219, 1996.

[11] Chun Guo, Kai Hu, Yanhong Fan, Yong Fu, and Meiqin Wang. Adding feeding forward back to the sponge construction. Cryptology ePrint Archive, Paper 2025/1006, 2025.

<!-- PDF page 22 -->

[12] Akinori Hosoyamada and Yu Sasaki. Finding hash collisions with quantum computers by using differential trails with smaller probability than birthday bound. In *EUROCRYPT 2020*, pages 249–279. Springer, 2020.

[13] Junhao Huang, Alexandre Adomnicăi, Jipeng Zhang, Wangchen Dai, Yao Liu, Ray CC Cheung, Çetin Kaya Koç, and Donglong Chen. Revisiting keccak and dilithium implementations on armv7-m. *IACR Transactions on Cryptographic Hardware and Embedded Systems*, 2024(2):1–24, 2024.

[14] Lingyue Qin, Jialiang Hua, Xiaoyang Dong, Hailun Yan, and Xiaoyun Wang. Meet-in-the-middle preimage attacks on sponge-based hashing. In *Annual International Conference on the Theory and Applications of Cryptographic Techniques*, pages 158–188. Springer, 2023.

[15] Yu Sasaki and Kazumaro Aoki. Finding preimages in full md5 faster than exhaustive search. In *Annual International Conference on the Theory and Applications of Cryptographic Techniques*, pages 134–152. Springer, 2009.

[16] André Schrottenloher and Marc Stevens. Simplified mitm modeling for permutations: New (quantum) attacks. In *Annual International Cryptology Conference*, pages 717–747. Springer, 2022.

[17] Siwei Sun, Shun Li, Zhiyu Zhang, Charlotte Lefevre, Bart Mennink, Zhen Qin, and Dengguo Feng. Permutation-based hashing with stronger (second) preimage resistance - application to hash-based signature schemes. Cryptology ePrint Archive, Paper 2025/963, 2025.

[18] Paul C Van Oorschot and Michael J Wiener. Parallel collision search with cryptanalytic applications. *Journal of cryptology*, 12(1):1–28, 1999.

<!-- PDF page 23 -->

## Supplementary Material

## A Table

**Table 12:** The differential distribution of the Mozi S-box.

|  | 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | a | b | c | d | e | f |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 0 | 16 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 1 | 0 | 0 | 0 | 4 | 0 | 0 | 0 | 0 | 4 | 4 | 4 | 0 | 0 | 0 | 0 | 0 |
| 2 | 0 | 0 | 4 | 2 | 4 | 2 | 0 | 0 | 0 | 0 | 0 | 2 | 0 | 2 | 0 | 0 |
| 3 | 0 | 2 | 0 | 0 | 0 | 0 | 0 | 2 | 2 | 0 | 2 | 2 | 2 | 2 | 2 | 0 |
| 4 | 0 | 4 | 0 | 0 | 0 | 0 | 0 | 4 | 0 | 4 | 0 | 0 | 0 | 0 | 0 | 4 |
| 5 | 0 | 0 | 0 | 0 | 0 | 4 | 0 | 0 | 4 | 0 | 4 | 0 | 0 | 0 | 0 | 4 |
| 6 | 0 | 0 | 4 | 2 | 4 | 2 | 0 | 0 | 0 | 0 | 0 | 2 | 0 | 2 | 0 | 0 |
| 7 | 0 | 2 | 0 | 0 | 0 | 0 | 0 | 2 | 2 | 0 | 2 | 2 | 2 | 2 | 2 | 0 |
| 8 | 0 | 0 | 0 | 0 | 4 | 0 | 4 | 0 | 0 | 0 | 0 | 0 | 4 | 0 | 4 | 0 |
| 9 | 0 | 0 | 0 | 0 | 2 | 2 | 2 | 2 | 0 | 0 | 0 | 0 | 2 | 2 | 2 | 2 |
| a | 4 | 0 | 0 | 2 | 0 | 2 | 0 | 0 | 0 | 0 | 0 | 2 | 0 | 2 | 4 | 0 |
| b | 0 | 0 | 0 | 2 | 2 | 0 | 2 | 2 | 2 | 2 | 2 | 0 | 0 | 2 | 0 | 0 |
| c | 0 | 2 | 0 | 2 | 0 | 2 | 0 | 2 | 0 | 2 | 0 | 2 | 0 | 2 | 0 | 2 |
| d | 0 | 2 | 0 | 2 | 2 | 0 | 2 | 0 | 0 | 2 | 0 | 2 | 2 | 0 | 2 | 0 |
| e | 0 | 2 | 4 | 0 | 0 | 0 | 0 | 2 | 0 | 2 | 0 | 0 | 4 | 0 | 0 | 2 |
| f | 0 | 2 | 0 | 0 | 2 | 2 | 2 | 0 | 2 | 0 | 2 | 2 | 0 | 0 | 0 | 2 |

## B Randomness Analysis Result

<!-- PDF page 24 -->

**Table 13:** The linear distribution of the Mozi S-box.

|  | 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | a | b | c | d | e | f |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 0 | 8 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 1 | 0 | 0 | 2 | 2 | 0 | 0 | 0 | 0 | 4 | 4 | 2 | 2 | -4 | 4 | 0 | 0 |
| 2 | 0 | 0 | -2 | 2 | 0 | 0 | 4 | 0 | 0 | 0 | 2 | -2 | 0 | 0 | 0 | -4 |
| 3 | 0 | 0 | -2 | 2 | 0 | 0 | -4 | 0 | 0 | 0 | -2 | 2 | 0 | 0 | 4 | 0 |
| 4 | 0 | 4 | 2 | 2 | 0 | 0 | 0 | 4 | 2 | 2 | 0 | 4 | 2 | -2 | -2 | -2 |
| 5 | 0 | 4 | 2 | 2 | 0 | 0 | 0 | -4 | 2 | 2 | 4 | 0 | 2 | -2 | 2 | 2 |
| 6 | 0 | 4 | 2 | -2 | 0 | 0 | 0 | 0 | -2 | -2 | 0 | 0 | -2 | 2 | -2 | 2 |
| 7 | 0 | -4 | 2 | -2 | 0 | 0 | 0 | 0 | 2 | 2 | 0 | 0 | 2 | -2 | -2 | 2 |
| 8 | 0 | 0 | 2 | 2 | -4 | 4 | 0 | 0 | 0 | 0 | -2 | -2 | 0 | 0 | 0 | 0 |
| 9 | 0 | 0 | -2 | -2 | 0 | 0 | 0 | 0 | 4 | -4 | 2 | 2 | 0 | 0 | 0 | 0 |
| a | 0 | 0 | -2 | 2 | 4 | 4 | 4 | 0 | 0 | 0 | -2 | 2 | 0 | 0 | 0 | 4 |
| b | 0 | 0 | 2 | -2 | 0 | 0 | 4 | 0 | 0 | 0 | -2 | 2 | 4 | 4 | 4 | 0 |
| c | 0 | 0 | 2 | -2 | 4 | 0 | 0 | 0 | -2 | 2 | 0 | 0 | -2 | -2 | 2 | -2 |
| d | 0 | 0 | -2 | 2 | 0 | -4 | 0 | 0 | -2 | 2 | 0 | 0 | 2 | 2 | -2 | 2 |
| e | 0 | 0 | 2 | 2 | 4 | 0 | 0 | 4 | 2 | -2 | 0 | -4 | 2 | 2 | 2 | 2 |
| f | 0 | 0 | -2 | -2 | 0 | 4 | 0 | 4 | -2 | 2 | 4 | 0 | 2 | 2 | 2 | 2 |

**Table 14:** GMT 0005-2021 Randomness Test Results of MOZI-384 with fully random input

| Test Item | Passed Samples | Failed Samples |
| --- | --- | --- |
| \(MonoBitFrequencyTest\) | 990 | 10 |
| \(FrequencyWithinBlockTest\) (\(m = 10000\)) | 989 | 11 |
| \(PokerTest\) (\(m = 4\)) | 991 | 9 |
| \(PokerTest\) (\(m = 8\)) | 988 | 12 |
| \(OverlappingTemplateMatchingTest\) (\(m = 3\), P1) | 988 | 12 |
| \(OverlappingTemplateMatchingTest\) (\(m = 3\), P2) | 991 | 9 |
| \(OverlappingTemplateMatchingTest\) (\(m = 5\), P1) | 984 | 16 |
| \(OverlappingTemplateMatchingTest\) (\(m = 5\), P2) | 989 | 11 |
| \(RunsTest\) | 987 | 13 |
| \(RunsDistributionTest\) | 990 | 10 |
| \(LongestRunOfOnesInABlockTest\) (\(m = 10000\), 1-run) | 985 | 15 |
| \(LongestRunOfOnesInABlockTest\) (\(m = 10000\), 0-run) | 995 | 5 |
| \(BinaryDerivativeTest\) (\(k = 3\)) | 986 | 14 |
| \(BinaryDerivativeTest\) (\(k = 7\)) | 982 | 18 |
| \(AutocorrelationTest\) (\(d = 1\)) | 987 | 13 |
| \(AutocorrelationTest\) (\(d = 2\)) | 994 | 6 |
| \(AutocorrelationTest\) (\(d = 8\)) | 989 | 11 |
| \(AutocorrelationTest\) (\(d = 16\)) | 989 | 11 |
| \(MatrixRankTest\) | 992 | 8 |
| \(CumulativeTest\) (Forward) | 986 | 14 |
| \(CumulativeTest\) (Backward) | 989 | 11 |
| \(ApproximateEntropyTest\) (\(m = 2\)) | 988 | 12 |
| \(ApproximateEntropyTest\) (\(m = 5\)) | 983 | 17 |
| \(LinearComplexityTest\) (\(m = 500\)) | 990 | 10 |
| \(LinearComplexityTest\) (\(m = 1000\)) | 990 | 10 |
| \(MaurerUniversalTest\) (\(L = 7, Q = 1280\)) | 985 | 15 |
| \(DiscreteFourierTransformTest\) | 989 | 11 |

<!-- PDF page 25 -->

**Table 15:** GMT 0005-2021 Randomness Test Results of MOZI-384 with high Hamming weight random input

| Test Item | Passed Samples | Failed Samples |
| --- | --- | --- |
| \(MonoBitFrequencyTest\) | 989 | 11 |
| \(FrequencyWithinBlockTest\) (\(m = 10000\)) | 991 | 9 |
| \(PokerTest\) (\(m = 4\)) | 991 | 9 |
| \(PokerTest\) (\(m = 8\)) | 990 | 10 |
| \(OverlappingTemplateMatchingTest\) (\(m = 3\), P1) | 986 | 14 |
| \(OverlappingTemplateMatchingTest\) (\(m = 3\), P2) | 988 | 12 |
| \(OverlappingTemplateMatchingTest\) (\(m = 5\), P1) | 992 | 8 |
| \(OverlappingTemplateMatchingTest\) (\(m = 5\), P2) | 992 | 8 |
| \(RunsTest\) | 989 | 11 |
| \(RunsDistributionTest\) | 994 | 6 |
| \(LongestRunOfOnesInABlockTest\) (\(m = 10000\), 1-run) | 993 | 7 |
| \(LongestRunOfOnesInABlockTest\) (\(m = 10000\), 0-run) | 991 | 9 |
| \(BinaryDerivativeTest\) (\(k = 3\)) | 987 | 13 |
| \(BinaryDerivativeTest\) (\(k = 7\)) | 984 | 16 |
| \(AutocorrelationTest\) (\(d = 1\)) | 989 | 11 |
| \(AutocorrelationTest\) (\(d = 2\)) | 989 | 11 |
| \(AutocorrelationTest\) (\(d = 8\)) | 986 | 14 |
| \(AutocorrelationTest\) (\(d = 16\)) | 991 | 9 |
| \(MatrixRankTest\) | 995 | 5 |
| \(CumulativeTest\) (Forward) | 992 | 8 |
| \(CumulativeTest\) (Backward) | 989 | 11 |
| \(ApproximateEntropyTest\) (\(m = 2\)) | 986 | 14 |
| \(ApproximateEntropyTest\) (\(m = 5\)) | 995 | 5 |
| \(LinearComplexityTest\) (\(m = 500\)) | 989 | 11 |
| \(LinearComplexityTest\) (\(m = 1000\)) | 991 | 9 |
| \(MaurerUniversalTest\) (\(L = 7, Q = 1280\)) | 988 | 12 |
| \(DiscreteFourierTransformTest\) | 985 | 15 |

<!-- PDF page 26 -->

**Table 16:** GMT 0005-2021 Randomness Test Results of MOZI-384 with low Hamming weight random input

| Test Item | Passed Samples | Failed Samples |
| --- | --- | --- |
| \(MonoBitFrequencyTest\) | 992 | 8 |
| \(FrequencyWithinBlockTest\) (\(m = 10000\)) | 987 | 13 |
| \(PokerTest\) (\(m = 4\)) | 992 | 8 |
| \(PokerTest\) (\(m = 8\)) | 986 | 14 |
| \(OverlappingTemplateMatchingTest\) (\(m = 3\), P1) | 993 | 7 |
| \(OverlappingTemplateMatchingTest\) (\(m = 3\), P2) | 992 | 8 |
| \(OverlappingTemplateMatchingTest\) (\(m = 5\), P1) | 986 | 14 |
| \(OverlappingTemplateMatchingTest\) (\(m = 5\), P2) | 987 | 13 |
| \(RunsTest\) | 991 | 9 |
| \(RunsDistributionTest\) | 988 | 12 |
| \(LongestRunOfOnesInABlockTest\) (\(m = 10000\), 1-run) | 995 | 5 |
| \(LongestRunOfOnesInABlockTest\) (\(m = 10000\), 0-run) | 992 | 8 |
| \(BinaryDerivativeTest\) (\(k = 3\)) | 989 | 11 |
| \(BinaryDerivativeTest\) (\(k = 7\)) | 991 | 9 |
| \(AutocorrelationTest\) (\(d = 1\)) | 991 | 9 |
| \(AutocorrelationTest\) (\(d = 2\)) | 994 | 6 |
| \(AutocorrelationTest\) (\(d = 8\)) | 993 | 7 |
| \(AutocorrelationTest\) (\(d = 16\)) | 995 | 5 |
| \(MatrixRankTest\) | 987 | 13 |
| \(CumulativeTest\) (Forward) | 994 | 6 |
| \(CumulativeTest\) (Backward) | 990 | 10 |
| \(ApproximateEntropyTest\) (\(m = 2\)) | 993 | 7 |
| \(ApproximateEntropyTest\) (\(m = 5\)) | 992 | 8 |
| \(LinearComplexityTest\) (\(m = 500\)) | 996 | 4 |
| \(LinearComplexityTest\) (\(m = 1000\)) | 993 | 7 |
| \(MaurerUniversalTest\) (\(L = 7, Q = 1280\)) | 982 | 18 |
| \(DiscreteFourierTransformTest\) | 991 | 9 |

<!-- PDF page 27 -->

**Table 17:** GMT 0005-2021 Randomness Test Results of MOZI-512 with fully random input

| Test Item | Passed Samples | Failed Samples |
| --- | --- | --- |
| \(MonoBitFrequencyTest\) | 991 | 9 |
| \(FrequencyWithinBlockTest\) \((m = 10000)\) | 990 | 10 |
| \(PokerTest\) \((m = 4)\) | 994 | 6 |
| \(PokerTest\) \((m = 8)\) | 987 | 13 |
| \(OverlappingTemplateMatchingTest\) \((m = 3, \text{P1})\) | 995 | 5 |
| \(OverlappingTemplateMatchingTest\) \((m = 3, \text{P2})\) | 993 | 7 |
| \(OverlappingTemplateMatchingTest\) \((m = 5, \text{P1})\) | 988 | 12 |
| \(OverlappingTemplateMatchingTest\) \((m = 5, \text{P2})\) | 991 | 9 |
| \(RunsTest\) | 989 | 11 |
| \(RunsDistributionTest\) | 991 | 9 |
| \(LongestRunOfOnesInABlockTest\) \((m = 10000, \text{1-run})\) | 986 | 14 |
| \(LongestRunOfOnesInABlockTest\) \((m = 10000, \text{0-run})\) | 991 | 9 |
| \(BinaryDerivativeTest\) \((k = 3)\) | 988 | 12 |
| \(BinaryDerivativeTest\) \((k = 7)\) | 989 | 11 |
| \(AutocorrelationTest\) \((d = 1)\) | 989 | 11 |
| \(AutocorrelationTest\) \((d = 2)\) | 996 | 4 |
| \(AutocorrelationTest\) \((d = 8)\) | 993 | 7 |
| \(AutocorrelationTest\) \((d = 16)\) | 989 | 11 |
| \(MatrixRankTest\) | 993 | 7 |
| \(CumulativeTest\) (Forward) | 985 | 15 |
| \(CumulativeTest\) (Backward) | 991 | 9 |
| \(ApproximateEntropyTest\) \((m = 2)\) | 995 | 5 |
| \(ApproximateEntropyTest\) \((m = 5)\) | 987 | 13 |
| \(LinearComplexityTest\) \((m = 500)\) | 991 | 9 |
| \(LinearComplexityTest\) \((m = 1000)\) | 991 | 9 |
| \(MaurerUniversalTest\) \((L = 7, Q = 1280)\) | 990 | 10 |
| \(DiscreteFourierTransformTest\) | 987 | 13 |

<!-- PDF page 28 -->

**Table 18:** GMT 0005-2021 Randomness Test Results of MOZI-512 with high Hamming weight random input

| Test Item | Passed Samples | Failed Samples |
| --- | --- | --- |
| \(MonoBitFrequencyTest\) | 991 | 9 |
| \(FrequencyWithinBlockTest\) \((m = 10000)\) | 992 | 8 |
| \(PokerTest\) \((m = 4)\) | 995 | 5 |
| \(PokerTest\) \((m = 8)\) | 986 | 14 |
| \(OverlappingTemplateMatchingTest\) \((m = 3, \text{P1})\) | 992 | 8 |
| \(OverlappingTemplateMatchingTest\) \((m = 3, \text{P2})\) | 990 | 10 |
| \(OverlappingTemplateMatchingTest\) \((m = 5, \text{P1})\) | 992 | 8 |
| \(OverlappingTemplateMatchingTest\) \((m = 5, \text{P2})\) | 990 | 10 |
| \(RunsTest\) | 982 | 18 |
| \(RunsDistributionTest\) | 992 | 8 |
| \(LongestRunOfOnesInABlockTest\) \((m = 10000, \text{1-run})\) | 995 | 5 |
| \(LongestRunOfOnesInABlockTest\) \((m = 10000, \text{0-run})\) | 989 | 11 |
| \(BinaryDerivativeTest\) \((k = 3)\) | 988 | 12 |
| \(BinaryDerivativeTest\) \((k = 7)\) | 990 | 10 |
| \(AutocorrelationTest\) \((d = 1)\) | 982 | 18 |
| \(AutocorrelationTest\) \((d = 2)\) | 994 | 6 |
| \(AutocorrelationTest\) \((d = 8)\) | 988 | 12 |
| \(AutocorrelationTest\) \((d = 16)\) | 990 | 10 |
| \(MatrixRankTest\) | 987 | 13 |
| \(CumulativeTest\) (Forward) | 990 | 10 |
| \(CumulativeTest\) (Backward) | 989 | 11 |
| \(ApproximateEntropyTest\) \((m = 2)\) | 992 | 8 |
| \(ApproximateEntropyTest\) \((m = 5)\) | 989 | 11 |
| \(LinearComplexityTest\) \((m = 500)\) | 989 | 11 |
| \(LinearComplexityTest\) \((m = 1000)\) | 990 | 10 |
| \(MaurerUniversalTest\) \((L = 7, Q = 1280)\) | 989 | 11 |
| \(DiscreteFourierTransformTest\) | 990 | 10 |

<!-- PDF page 29 -->

**Table 19:** GMT 0005-2021 Randomness Test Results of MOZI-512 with low Hamming weight random input

| Test Item | Passed Samples | Failed Samples |
| --- | --- | --- |
| \(MonoBitFrequencyTest\) | 988 | 12 |
| \(FrequencyWithinBlockTest\) \((m = 10000)\) | 986 | 14 |
| \(PokerTest\) \((m = 4)\) | 992 | 8 |
| \(PokerTest\) \((m = 8)\) | 987 | 13 |
| \(OverlappingTemplateMatchingTest\) \((m = 3, \text{P1})\) | 994 | 6 |
| \(OverlappingTemplateMatchingTest\) \((m = 3, \text{P2})\) | 992 | 8 |
| \(OverlappingTemplateMatchingTest\) \((m = 5, \text{P1})\) | 994 | 6 |
| \(OverlappingTemplateMatchingTest\) \((m = 5, \text{P2})\) | 991 | 9 |
| \(RunsTest\) | 988 | 12 |
| \(RunsDistributionTest\) | 988 | 12 |
| \(LongestRunOfOnesInABlockTest\) \((m = 10000, \text{1-run})\) | 993 | 7 |
| \(LongestRunOfOnesInABlockTest\) \((m = 10000, \text{0-run})\) | 988 | 12 |
| \(BinaryDerivativeTest\) \((k = 3)\) | 988 | 12 |
| \(BinaryDerivativeTest\) \((k = 7)\) | 992 | 8 |
| \(AutocorrelationTest\) \((d = 1)\) | 988 | 12 |
| \(AutocorrelationTest\) \((d = 2)\) | 990 | 10 |
| \(AutocorrelationTest\) \((d = 8)\) | 989 | 11 |
| \(AutocorrelationTest\) \((d = 16)\) | 993 | 7 |
| \(MatrixRankTest\) | 990 | 10 |
| \(CumulativeTest\) (Forward) | 988 | 12 |
| \(CumulativeTest\) (Backward) | 986 | 14 |
| \(ApproximateEntropyTest\) \((m = 2)\) | 994 | 6 |
| \(ApproximateEntropyTest\) \((m = 5)\) | 994 | 6 |
| \(LinearComplexityTest\) \((m = 500)\) | 995 | 5 |
| \(LinearComplexityTest\) \((m = 1000)\) | 991 | 9 |
| \(MaurerUniversalTest\) \((L = 7, Q = 1280)\) | 988 | 12 |
| \(DiscreteFourierTransformTest\) | 988 | 12 |

<!-- PDF page 30 -->

**Table 20:** GMT 0005-2021 Randomness Test Results of MOZI-768 with fully random input

| Test Item | Passed Samples | Failed Samples |
| --- | --- | --- |
| \(MonoBitFrequencyTest\) | 990 | 10 |
| \(FrequencyWithinBlockTest\) \((m = 10000)\) | 989 | 11 |
| \(PokerTest\) \((m = 4)\) | 992 | 8 |
| \(PokerTest\) \((m = 8)\) | 995 | 5 |
| \(OverlappingTemplateMatchingTest\) \((m = 3, \text{P1})\) | 992 | 8 |
| \(OverlappingTemplateMatchingTest\) \((m = 3, \text{P2})\) | 990 | 10 |
| \(OverlappingTemplateMatchingTest\) \((m = 5, \text{P1})\) | 995 | 5 |
| \(OverlappingTemplateMatchingTest\) \((m = 5, \text{P2})\) | 989 | 11 |
| \(RunsTest\) | 990 | 10 |
| \(RunsDistributionTest\) | 991 | 9 |
| \(LongestRunOfOnesInABlockTest\) \((m = 10000, \text{1-run})\) | 987 | 13 |
| \(LongestRunOfOnesInABlockTest\) \((m = 10000, \text{0-run})\) | 989 | 11 |
| \(BinaryDerivativeTest\) \((k = 3)\) | 991 | 9 |
| \(BinaryDerivativeTest\) \((k = 7)\) | 994 | 6 |
| \(AutocorrelationTest\) \((d = 1)\) | 990 | 10 |
| \(AutocorrelationTest\) \((d = 2)\) | 993 | 7 |
| \(AutocorrelationTest\) \((d = 8)\) | 990 | 10 |
| \(AutocorrelationTest\) \((d = 16)\) | 992 | 8 |
| \(MatrixRankTest\) | 986 | 14 |
| \(CumulativeTest\) (Forward) | 992 | 8 |
| \(CumulativeTest\) (Backward) | 993 | 7 |
| \(ApproximateEntropyTest\) \((m = 2)\) | 992 | 8 |
| \(ApproximateEntropyTest\) \((m = 5)\) | 992 | 8 |
| \(LinearComplexityTest\) \((m = 500)\) | 988 | 12 |
| \(LinearComplexityTest\) \((m = 1000)\) | 985 | 15 |
| \(MaurerUniversalTest\) \((L = 7, Q = 1280)\) | 992 | 8 |
| \(DiscreteFourierTransformTest\) | 987 | 13 |

<!-- PDF page 31 -->

**Table 21:** GMT 0005-2021 Randomness Test Results of MOZI-768 with high Hamming weight random input

| Test Item | Passed Samples | Failed Samples |
| --- | --- | --- |
| \(MonoBitFrequencyTest\) | 988 | 12 |
| \(FrequencyWithinBlockTest\) \((m = 10000)\) | 988 | 12 |
| \(PokerTest\) \((m = 4)\) | 982 | 18 |
| \(PokerTest\) \((m = 8)\) | 988 | 12 |
| \(OverlappingTemplateMatchingTest\) \((m = 3, \text{P1})\) | 993 | 7 |
| \(OverlappingTemplateMatchingTest\) \((m = 3, \text{P2})\) | 995 | 5 |
| \(OverlappingTemplateMatchingTest\) \((m = 5, \text{P1})\) | 991 | 9 |
| \(OverlappingTemplateMatchingTest\) \((m = 5, \text{P2})\) | 989 | 11 |
| \(RunsTest\) | 985 | 15 |
| \(RunsDistributionTest\) | 988 | 12 |
| \(LongestRunOfOnesInABlockTest\) \((m = 10000, \text{1-run})\) | 986 | 14 |
| \(LongestRunOfOnesInABlockTest\) \((m = 10000, \text{0-run})\) | 992 | 8 |
| \(BinaryDerivativeTest\) \((k = 3)\) | 994 | 6 |
| \(BinaryDerivativeTest\) \((k = 7)\) | 990 | 10 |
| \(AutocorrelationTest\) \((d = 1)\) | 985 | 15 |
| \(AutocorrelationTest\) \((d = 2)\) | 989 | 11 |
| \(AutocorrelationTest\) \((d = 8)\) | 989 | 11 |
| \(AutocorrelationTest\) \((d = 16)\) | 996 | 4 |
| \(MatrixRankTest\) | 989 | 11 |
| \(CumulativeTest\) (Forward) | 987 | 13 |
| \(CumulativeTest\) (Backward) | 988 | 12 |
| \(ApproximateEntropyTest\) \((m = 2)\) | 992 | 8 |
| \(ApproximateEntropyTest\) \((m = 5)\) | 992 | 8 |
| \(LinearComplexityTest\) \((m = 500)\) | 991 | 9 |
| \(LinearComplexityTest\) \((m = 1000)\) | 995 | 5 |
| \(MaurerUniversalTest\) \((L = 7, Q = 1280)\) | 985 | 15 |
| \(DiscreteFourierTransformTest\) | 982 | 18 |

<!-- PDF page 32 -->

**Table 22:** GMT 0005-2021 Randomness Test Results of MOZI-768 with low Hamming weight random input

| Test Item | Passed Samples | Failed Samples |
| --- | --- | --- |
| \(MonoBitFrequencyTest\) | 994 | 6 |
| \(FrequencyWithinBlockTest\) \((m = 10000)\) | 988 | 12 |
| \(PokerTest\) \((m = 4)\) | 993 | 7 |
| \(PokerTest\) \((m = 8)\) | 990 | 10 |
| \(OverlappingTemplateMatchingTest\) \((m = 3, \text{P1})\) | 995 | 5 |
| \(OverlappingTemplateMatchingTest\) \((m = 3, \text{P2})\) | 996 | 4 |
| \(OverlappingTemplateMatchingTest\) \((m = 5, \text{P1})\) | 995 | 5 |
| \(OverlappingTemplateMatchingTest\) \((m = 5, \text{P2})\) | 997 | 3 |
| \(RunsTest\) | 989 | 11 |
| \(RunsDistributionTest\) | 987 | 13 |
| \(LongestRunOfOnesInABlockTest\) \((m = 10000, \text{1-run})\) | 989 | 11 |
| \(LongestRunOfOnesInABlockTest\) \((m = 10000, \text{0-run})\) | 994 | 6 |
| \(BinaryDerivativeTest\) \((k = 3)\) | 991 | 9 |
| \(BinaryDerivativeTest\) \((k = 7)\) | 985 | 15 |
| \(AutocorrelationTest\) \((d = 1)\) | 989 | 11 |
| \(AutocorrelationTest\) \((d = 2)\) | 997 | 3 |
| \(AutocorrelationTest\) \((d = 8)\) | 986 | 14 |
| \(AutocorrelationTest\) \((d = 16)\) | 994 | 6 |
| \(MatrixRankTest\) | 990 | 10 |
| \(CumulativeTest\) (Forward) | 992 | 8 |
| \(CumulativeTest\) (Backward) | 991 | 9 |
| \(ApproximateEntropyTest\) \((m = 2)\) | 995 | 5 |
| \(ApproximateEntropyTest\) \((m = 5)\) | 995 | 5 |
| \(LinearComplexityTest\) \((m = 500)\) | 991 | 9 |
| \(LinearComplexityTest\) \((m = 1000)\) | 988 | 12 |
| \(MaurerUniversalTest\) \((L = 7, Q = 1280)\) | 991 | 9 |
| \(DiscreteFourierTransformTest\) | 989 | 11 |

<!-- PDF page 33 -->

**Table 23:** GMT 0005-2021 Randomness Test Results of MOZI-1024 with high Hamming weight random input

| Test Item | Passed Samples | Failed Samples |
| --- | --- | --- |
| \(MonoBitFrequencyTest\) | 993 | 7 |
| \(FrequencyWithinBlockTest\) \((m = 10000)\) | 990 | 10 |
| \(PokerTest\) \((m = 4)\) | 991 | 9 |
| \(PokerTest\) \((m = 8)\) | 988 | 12 |
| \(OverlappingTemplateMatchingTest\) \((m = 3, \text{P1})\) | 990 | 10 |
| \(OverlappingTemplateMatchingTest\) \((m = 3, \text{P2})\) | 990 | 10 |
| \(OverlappingTemplateMatchingTest\) \((m = 5, \text{P1})\) | 990 | 10 |
| \(OverlappingTemplateMatchingTest\) \((m = 5, \text{P2})\) | 992 | 8 |
| \(RunsTest\) | 992 | 8 |
| \(RunsDistributionTest\) | 993 | 7 |
| \(LongestRunOfOnesInABlockTest\) \((m = 10000, \text{1-run})\) | 988 | 12 |
| \(LongestRunOfOnesInABlockTest\) \((m = 10000, \text{0-run})\) | 981 | 19 |
| \(BinaryDerivativeTest\) \((k = 3)\) | 988 | 12 |
| \(BinaryDerivativeTest\) \((k = 7)\) | 990 | 10 |
| \(AutocorrelationTest\) \((d = 1)\) | 992 | 8 |
| \(AutocorrelationTest\) \((d = 2)\) | 989 | 11 |
| \(AutocorrelationTest\) \((d = 8)\) | 988 | 12 |
| \(AutocorrelationTest\) \((d = 16)\) | 989 | 11 |
| \(MatrixRankTest\) | 991 | 9 |
| \(CumulativeTest\) (Forward) | 993 | 7 |
| \(CumulativeTest\) (Backward) | 995 | 5 |
| \(ApproximateEntropyTest\) \((m = 2)\) | 990 | 10 |
| \(ApproximateEntropyTest\) \((m = 5)\) | 997 | 3 |
| \(LinearComplexityTest\) \((m = 500)\) | 986 | 14 |
| \(LinearComplexityTest\) \((m = 1000)\) | 991 | 9 |
| \(MaurerUniversalTest\) \((L = 7, Q = 1280)\) | 990 | 10 |
| \(DiscreteFourierTransformTest\) | 988 | 12 |

<!-- PDF page 34 -->

**Table 24:** GMT 0005-2021 Randomness Test Results of MOZI-1024 with low Hamming weight random input

| Test Item | Passed Samples | Failed Samples |
| --- | --- | --- |
| \(MonoBitFrequencyTest\) | 989 | 11 |
| \(FrequencyWithinBlockTest\) \((m = 10000)\) | 991 | 9 |
| \(PokerTest\) \((m = 4)\) | 989 | 11 |
| \(PokerTest\) \((m = 8)\) | 994 | 6 |
| \(OverlappingTemplateMatchingTest\) \((m = 3, \text{P1})\) | 991 | 9 |
| \(OverlappingTemplateMatchingTest\) \((m = 3, \text{P2})\) | 988 | 12 |
| \(OverlappingTemplateMatchingTest\) \((m = 5, \text{P1})\) | 989 | 11 |
| \(OverlappingTemplateMatchingTest\) \((m = 5, \text{P2})\) | 990 | 10 |
| \(RunsTest\) | 997 | 3 |
| \(RunsDistributionTest\) | 987 | 13 |
| \(LongestRunOfOnesInABlockTest\) \((m = 10000, \text{1-run})\) | 994 | 6 |
| \(LongestRunOfOnesInABlockTest\) \((m = 10000, \text{0-run})\) | 991 | 9 |
| \(BinaryDerivativeTest\) \((k = 3)\) | 984 | 16 |
| \(BinaryDerivativeTest\) \((k = 7)\) | 991 | 9 |
| \(AutocorrelationTest\) \((d = 1)\) | 997 | 3 |
| \(AutocorrelationTest\) \((d = 2)\) | 991 | 9 |
| \(AutocorrelationTest\) \((d = 8)\) | 989 | 11 |
| \(AutocorrelationTest\) \((d = 16)\) | 992 | 8 |
| \(MatrixRankTest\) | 993 | 7 |
| \(CumulativeTest\) (Forward) | 988 | 12 |
| \(CumulativeTest\) (Backward) | 988 | 12 |
| \(ApproximateEntropyTest\) \((m = 2)\) | 991 | 9 |
| \(ApproximateEntropyTest\) \((m = 5)\) | 992 | 8 |
| \(LinearComplexityTest\) \((m = 500)\) | 990 | 10 |
| \(LinearComplexityTest\) \((m = 1000)\) | 983 | 17 |
| \(MaurerUniversalTest\) \((L = 7, Q = 1280)\) | 987 | 13 |
| \(DiscreteFourierTransformTest\) | 990 | 10 |
