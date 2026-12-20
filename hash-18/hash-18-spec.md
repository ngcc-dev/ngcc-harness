<!-- PDF page 1 -->

# Megascon Hash function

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

2.4 Permutation 6

2.4.1 Substitution Layer 6

2.4.2 Bit Permutation 7

2.4.3 Linear Diffusion Layer 7

2.4.4 Addition of Constants 8

3 Design Rationale 8

3.1 Design of the Permutation 8

3.1.1 Choice of the S-box Operation 8

3.1.2 Choice of Bit Permutation 8

3.1.3 Choice of the linear layer 9

4 Security Claims 9

5 Security Analysis 9

5.1 Theoretical Security Analysis 9

5.2 Practical Security Analysis 10

5.2.1 Security against linear and differential cryptanalysis 10

5.2.2 Meet-in-the-middle Attack 10

5.3 Quantum Analysis 11

5.4 Randomness Analysis 12

5.5 Resistance to Length Extension Attacks 12

6 Features 12

7 Implementation 13

7.1 SIMD and Parallel implementation 13

7.1.1 S-boxes 13

7.1.2 Row-mix 15

7.1.3 Round Constant 16

7.2 Resource-constrained Implementation 16

7.3 Software Implementation Performance 17

7.4 Hardware 17

A Randomness Analysis Result 21

<!-- PDF page 3 -->

## 1 Introduction

Megascon is a permutation-based design inspired by the Ascon family, but adapted to operate on a significantly larger 2048-bit state. The state is organized as an \(8 \times 256\) bitslice matrix, with the goal of preserving efficient software execution while providing a larger security margin suitable for post-quantum settings.

Its nonlinear layer is based on an extension of the \(\chi\) transformation to inputs with an even number of bits, as introduced in ChiLow. This allows Megascon to retain a simple and low-latency Boolean structure while operating naturally on 8-bit vertical slices of the state.

The linear layer is inspired by Ascon's diffusion strategy, but is adapted to work efficiently on 256-bit rows. It relies on rotations and XOR operations over 64-bit words within each row, making it well suited to bitsliced software implementations on modern processors. Altogether, Megascon combines Ascon-like design principles with a wider state and a diffusion layer tailored for high-performance software. Megascon works in two modes of operations, *i.e.*, the Sponge function [5] and the feed-forward Sponge [9, 15].

## 2 Specification

### 2.1 Notations

| Symbol | Meaning |
| --- | --- |
| \(a/b\) | number of rounds of the permutation, \(a = 20\) and \(b = 24\) |
| \(r\) | size of rate or outer part in bit |
| \(c\) | size of capacity or inner part in bit |
| \(h\) | sizes of the digest in bits |
| \(\mathrm{MSB}_s(x)\) | the most significant \(s\) bits of \(x\) |
| \(\mathrm{LSB}_s(x)\) | the least significant \(s\) bits of \(x\) |

### 2.2 Parameters

Megascon is a family of hash functions, which has 4 variants with digest bit-size \(h\)=384, 512, 768, and 1024 bits, denoted as (Megascon-384, Megascon-512, Megascon-768, and Megascon-1024). Besides, two extendable output functions (XOFs) to produce hash outputs of arbitrary length are defined as Megascon-384-Xof and Megascon-512-Xof.

- For Megascon-384 and Megascon-512, the hash functions are built on the Sponge function [5], which is defined as \(\mathtt{SPONGE}_{h,r,a}(M, \ell)\) parameterized by the digest length \(h\), the rate \(r\), the number of rounds \(a\) of the permutation \(p^a\) (\(p\) is a single round of the permutation), the input message \(M\) and output bitsize \(\ell\) (if \(h \neq 0\), \(\ell = h\)). \(\mathtt{SPONGE}_{h,r,a}(M, \ell)\) maps an input message \(M\) of arbitrary length to a fixed-length hash output \(T\):

\[
\mathtt{SPONGE}_{h,r,a}(M, \ell) = T, \text{ where } \lvert T \rvert = h \text{ bits.} \tag{1}
\]

<!-- PDF page 4 -->

- For Megascon-768 and Megascon-1024, the hash functions are built on the feed-forward Sponge function [9], which is defined as \(\mathtt{F\text{-}SPONGE}_{h,r,b}(M)\) parameterized by the digest length \(h\), the rate \(r\), the number of rounds \(b\) of the permutation \(p^b\) (\(p\) is a single round of the permutation), the input message \(M\). \(\mathtt{F\text{-}SPONGE}_{h,r,b}(M)\) maps an input message \(M\) of bitsize smaller than \(2^{64}\) to a fixed-length hash output \(T\):

\[
\mathtt{F\text{-}SPONGE}_{h,r,b}(M) = T, \text{ where } \lvert T \rvert = h \text{ bits.} \tag{2}
\]

- For Megascon-384-Xof and Megascon-512-Xof, the sponge function \(\mathtt{SPONGE}_{h,r,a}(M, \ell)\) is applied with \(h = 0\). The output is of arbitrary bitsize \(\ell\).

\[
\mathtt{SPONGE}_{0,r,a}(M, \ell) = T, \text{ where } \lvert T \rvert = \ell \text{ bits.} \tag{3}
\]

Table 1 summarizes the recommended instances for hash functions and and XOF with specified parameters.

**Table 1:** Parameters for recommended hashing functions and XOFs

| Name | Algorithm | Bit size of / digest (\(h\)) | Bit size of / capacity(\(c\)) | Bit size of / rate (\(r\)) | state | Rounds |
| --- | --- | --- | --- | --- | --- | --- |
| Megascon-384 | \(\mathtt{SPONGE}_{384,1280,20}(M, \ell)\) | 384 | 768 | 1280 | 2048 | 15 |
| Megascon-512 | \(\mathtt{SPONGE}_{512,1024,20}(M, \ell)\) | 512 | 1024 | 1024 | 2048 | 15 |
| Megascon-768 | \(\mathtt{F\text{-}SPONGE}_{768,1216,24}(M)\) | 768 | 832 | 1216 | 2048 | 16 |
| Megascon-1024 | \(\mathtt{F\text{-}SPONGE}_{1024,960,24}(M)\) | 1024 | 1088 | 960 | 2048 | 16 |
| Megascon-384-XOF | \(\mathtt{SPONGE}_{0,1280,20}(M, \ell)\) | arbitrary | 768 | 1280 | 2048 | 15 |
| Megascon-512-XOF | \(\mathtt{SPONGE}_{0,1024,20}(M, \ell)\) | arbitrary | 1024 | 1024 | 2048 | 15 |

### 2.3 Sponge function and Feed-forward Sponge

**Figure 1:** Sponge function

> **[Figure description]** Sponge construction. Two horizontal wires run left to right: a rate wire on top (initial value \(0^r\) at the left) and a capacity wire below (initial value \(0^c\)). Every wire segment is marked with a slash and a width label: \(r\) on rate segments, \(c\) on capacity segments. Each box is a tall grey permutation box labelled \(p^a\); the rate wire enters at its upper left and the capacity wire at its lower left; both wires leave on its right. Left to right:
>
> 1. Absorbing phase, box 1: message \(M_1\) (arrow from above) is XORed (\(\oplus\)) into the rate wire (\(0^r\)) just before the first \(p^a\); the capacity wire \(0^c\) enters the first \(p^a\) directly. Outputs of box 1: rate (\(r\)) and capacity (\(c\)).
> 2. Box 2: \(M_2\) is XORed into the rate output of box 1 before the second \(p^a\); the capacity output of box 1 enters the second \(p^a\) directly. The outputs of box 2 (rate and capacity) end in arrows pointing right towards "...".
> 3. After "..." the wires continue (\(r\) and \(c\)): \(M_s\) is XORed into the rate wire before a further \(p^a\) (the last absorbing box); the capacity wire enters it directly.
> 4. A vertical dashed line directly to the right of the \(p^a\) that absorbs \(M_s\) separates the absorbing phase (left) from the squeezing phase (right).
> 5. Squeezing phase: after the dashed line the rate wire (\(r\)) and capacity wire (\(c\)) go into a further \(p^a\) box with no message input (box 4), whose rate output (\(r\)) and capacity output (\(c\)) go into another \(p^a\) box (box 5); the outputs of box 5 (\(r\), \(c\)) end in arrows pointing right towards "...".
> 6. Output wire: a top line runs above the rate wire to the right, ending in an arrow labelled \(\mathrm{Trunc}_\ell\) pointing at the output \(T\). Three vertical taps connect the rate wire to this top line: the first right after the dashed line (rate output of the \(M_s\) box, before box 4), the second at the rate output of box 4 (before box 5), the third at the rate output of box 5. The capacity wire is not tapped.

**Sponge function \(\mathtt{SPONGE}_{h,r,a}(M, \ell)\).** The Sponge structure is given in Figure 1 and \(\mathtt{SPONGE}_{h,r,a}(M, \ell)\) is specified in Algorithm 1.

<!-- PDF page 5 -->

**Algorithm 1:** The Sponge function \(\mathtt{SPONGE}_{h,r,a}(M, \ell)\)

**Input:** Message \(M \in \{0,1\}^*\), output bitsize \(\ell \le h\) or arbitrary if \(h = 0\) \
**Output:** Digest \(T \in \{0,1\}^{\ell}\) \
/\* Initialization \*/ \
1: \(\mathcal{I} \leftarrow 0^{2048}\) \
/\* Absorbing \*/ \
2: \(M_1, ..., M_s \leftarrow M \Vert 1 \Vert 0^*\), where the bitsize of \(M_i\) (\(1 \le i \le s\)) is \(r\) bits \
3: **for** \(i = 1\) **to** \(s\) **do** \
4: &emsp;\(\mathcal{I} \leftarrow p^a(\mathcal{I} \oplus (M_i \Vert 0^{2048-r}))\) \
/\* Squeezing \*/ \
5: \(\lambda \leftarrow \left\lfloor \frac{\ell}{r} \right\rfloor\) \
6: \(Z \leftarrow \mathrm{MSB}_r(\mathcal{I})\) \
7: **for** \(i = 1\) **to** \(\lambda\) **do** \
8: &emsp;\(\mathcal{I} \leftarrow p^a(\mathcal{I})\) \
9: &emsp;\(Z \leftarrow Z \Vert \mathrm{MSB}_r(\mathcal{I})\) \
10: **return** \(T = MSB_{\ell}(Z)\)

**Feed-forward Sponge Function \(\mathtt{F\text{-}SPONGE}_{h,r,b}(M)\).** The feed-forward sponge construction [15, 9] is given in Figure 2, and \(\mathtt{F\text{-}SPONGE}_{1024,960,24}(M)\) is specified in Algorithm 2.

**Figure 2:** Feed-forward Sponge function

> **[Figure description]** Feed-forward sponge construction. Two horizontal wires run left to right: a rate wire on top (initial value \(0^r\)) and a capacity wire below (initial value \(0^c\)). Wire segments carry a slash and width label: \(r\) on rate segments, \(c\) on capacity segments; the first capacity segment is labelled \(c \ge h\). Each permutation is a tall grey box labelled \(p^b\); the rate wire enters at its upper left, the capacity wire at its lower left, and both leave on the right. Left to right:
>
> 1. Box 1: message \(M_1\) (arrow from above) is XORed (\(\oplus\)) into the rate wire \(0^r\) before the first \(p^b\). The capacity wire \(0^c\) (\(c \ge h\)) enters the first \(p^b\); at the point just before the box a feed-forward wire branches off, runs down and under the box and comes up from below into a \(\oplus\) on the capacity wire at the capacity output of \(p^b\). The capacity output of the box is XORed with the capacity input of the same box; the result (labelled \(c\)) goes to box 2. The rate output of box 1 (labelled \(r\)) goes to the \(\oplus\) with \(M_2\).
> 2. Box 2: \(M_2\) is XORed into the rate wire before the second \(p^b\); the capacity wire (\(c\)) enters \(p^b\) with the same feed-forward wire under the box to a \(\oplus\) at the capacity output. The rate output of box 2 ends in an arrow pointing right (no \(\oplus\)) towards "..."; the capacity output (after the \(\oplus\)) ends in an arrow pointing right towards "...".
> 3. After "..." the rate wire (\(r\)) and capacity wire (\(c\)) continue. Box \(s-1\): \(M_{s-1}\) is XORed into the rate wire before \(p^b\); the capacity wire (\(c\)) enters \(p^b\) directly (no \(\oplus\) before the box) with a feed-forward wire under the box to a \(\oplus\) at the capacity output.
> 4. Box \(s\): the rate output of box \(s-1\) (\(r\)) is XORed with \(M_s\) before the last \(p^b\). The capacity output of box \(s-1\) (\(c\)) passes through a \(\oplus\) with the constant 1 (arrow from below, labelled \(1\)) and then enters the last \(p^b\); the feed-forward wire for this box branches off after this \(\oplus\) (after the XOR with 1), runs under the box and enters from below a \(\oplus\) at the capacity output of the last \(p^b\). The rate output of the last box has no output wire.
> 5. The output of this last \(\oplus\) goes through \(\mathrm{LSB}_h\) (label on the arrow) to the output \(T\).

<!-- PDF page 6 -->

**Algorithm 2:** The feed-forward Sponge function \(\mathtt{F\text{-}SPONGE}_{h,r,b}(M)\)

**Input:** Message \(M \in \{0,1\}^*\) \
**Output:** Digest \(T \in \{0,1\}^h\) \
/\* Initialization \*/ \
1: \(\mathcal{I} \leftarrow 0^{2048}\) \
/\* Absorbing \*/ \
2: \(M_1, ..., M_s \leftarrow M \Vert 1 \Vert 0^*\), where the bitsize of \(M_i\) (\(1 \le i \le s\)) is \(r\) bits \
3: **for** \(i = 1\) **to** \(s\) **do** \
4: &emsp;**if** \(i \neq s\) **then** \
5: &emsp;&emsp;\(\mathcal{I} \leftarrow \mathcal{I} \oplus (M_i \Vert 0^{2048-r})\) \
6: &emsp;**else** \
7: &emsp;&emsp;\(\mathcal{I} \leftarrow \mathcal{I} \oplus (M_i \Vert 1 \Vert 0^{2048-r-1})\) \
8: &emsp;\(\mathcal{I} \leftarrow (0^r \Vert \mathrm{LSB}_{2048-r}(\mathcal{I})) \oplus p^b(\mathcal{I})\) \
/\* Squeezing \*/ \
9: \(T \leftarrow \mathrm{LSB}_h(\mathcal{I})\) \
10: **return** \(T\)

### 2.4 Permutation

The main component of Megascon is a 2048-bit permutation \(p\) composed of four steps:

\[
p = p_C \circ p_L \circ p_\pi \circ p_S .
\]

The state is represented as an \(8 \times 256\) bitslice matrix

\[
S = (x_0, x_1, \ldots, x_7),
\]

where each row \(x_i\) is a 256-bit word. Each row is further decomposed into four 64-bit words:

\[
x_i = x_{i,0} \parallel x_{i,1} \parallel x_{i,2} \parallel x_{i,3}.
\]

The external bit string is mapped to the state in a row-wise order. More precisely, for an external bit index \(j\), the corresponding state bit is \(x_i[\ell]\), where

\[
j = 256i + \ell, \qquad 0 \le i \le 7, \quad 0 \le \ell \le 255.
\]

Equivalently, the state is traversed row by row, from \(x_0\) to \(x_7\). This ordering is used when the rate part of the state is filled during absorbing and read during squeezing.

#### 2.4.1 Substitution Layer

The substitution layer \(p_S\) applies 256 parallel instances of an 8-bit S-box to the columns of the state. For each column position \(j\), the bits

\[
(x_0[j], x_1[j], \ldots, x_7[j])
\]

<!-- PDF page 7 -->

are updated using the 8-bit \(\chi\)-like transformation introduced in ChiLow for even-dimensional inputs. With input bits \((u_0, \ldots, u_7)\) and output bits \((v_0, \ldots, v_7)\), the S-box is defined by

\[
\begin{aligned}
v_0 &= u_0 \oplus (\lnot u_1 \land u_2), \\
v_1 &= u_4 \oplus (\lnot u_2 \land u_0), \\
v_2 &= u_3 \oplus (\lnot u_0 \land u_1), \\
v_3 &= \lnot u_1 \oplus (\lnot u_4 \land \lnot u_5), \\
v_4 &= u_2 \oplus (\lnot u_5 \land u_6), \\
v_5 &= u_5 \oplus (\lnot u_6 \land u_7), \\
v_6 &= u_6 \oplus (\lnot u_7 \land u_3), \\
v_7 &= u_7 \oplus (\lnot u_3 \land u_4).
\end{aligned}
\]

#### 2.4.2 Bit Permutation

After the substitution layer, a fixed permutation \(p_\pi\) is applied to the eight rows of the bitsliced state. The permutation is

\[
\pi = (1, 7, 5, 2, 4, 6, 0, 3),
\]

meaning that row \(i\) is moved to row \(\pi(i)\):

\[
x_{\pi(i)} \leftarrow x_i, \qquad 0 \le i < 8.
\]

#### 2.4.3 Linear Diffusion Layer

The linear diffusion layer \(p_L\) acts independently on each 256-bit row. For row \(i\), let

\[
x_i = x_{i,0} \parallel x_{i,1} \parallel x_{i,2} \parallel x_{i,3},
\]

where each \(x_{i,j}\) is a 64-bit word. The output words are defined by

\[
\begin{aligned}
y_{i,j} = x_{i,j} &\oplus (x_{i,j+1} \lll a_i) \oplus (x_{i,j+2} \lll b_i) \\
&\oplus (x_{i,j+3} \lll c_i) \oplus (x_{i,j} \lll d_i),
\end{aligned}
\]

where the word indices are taken modulo 4, and \(\lll\) denotes rotation to the left inside a 64-bit word.

The rotation constants are

| \(i\) | \(a_i\) | \(b_i\) | \(c_i\) | \(d_i\) |
| --- | --- | --- | --- | --- |
| 0 | 1 | 3 | 14 | 36 |
| 1 | 2 | 5 | 23 | 60 |
| 2 | 4 | 15 | 17 | 24 |
| 3 | 7 | 9 | 12 | 40 |
| 4 | 26 | 46 | 13 | 37 |
| 5 | 49 | 6 | 50 | 25 |
| 6 | 55 | 19 | 56 | 57 |
| 7 | 58 | 47 | 61 | 28 |

<!-- PDF page 8 -->

#### 2.4.4 Addition of Constants

The constant addition step \(p_C\) xors a round-dependent 64-bit constant \(c_r\) into the first word of the first row:

\[
x_{0,0} \leftarrow x_{0,0} \oplus c_r .
\]

The constants \(c_r\) are generated independently for each round and are used to break symmetries between rounds.

## 3 Design Rationale

### 3.1 Design of the Permutation

#### 3.1.1 Choice of the S-box Operation

The \(\chi\chi\) S-box used in Megascon inherits its structure from Daemen's \(\chi\) transformation, while extending it to even dimensions as introduced in ChiLow [3]. This construction is particularly well suited for low-latency implementations. Indeed, each output bit is expressed as a simple quadratic Boolean function involving only one AND operation and a small number of XOR and NOT operations. As a result, the overall circuit depth is very small, since the nonlinear part can be evaluated in essentially a single layer of AND gates followed by linear operations. This type of structure is known to achieve optimal or near-optimal latency complexity for Boolean functions implemented over standard gate sets such as \(\{\mathsf{AND}, \mathsf{XOR}, \mathsf{NOT}\}\), where latency is driven by the longest dependency path in the circuit.

Moreover, the \(\chi\chi\) construction preserves the locality and regularity of the original \(\chi\) function, meaning that each output bit depends only on a small number of neighboring input bits. This leads to highly parallelizable implementations and avoids long dependency chains, which are the main source of latency in hardware and bitsliced software. In addition, \(\chi\chi\) naturally defines a permutation in even dimension, allowing to work on states of size a power of 2.

Altogether, the combination of low algebraic degree, minimal multiplicative complexity, and short dependency chains makes \(\chi\chi\) an excellent candidate for low-latency S-box design, especially in wide bitsliced permutations such as Megascon.

#### 3.1.2 Choice of Bit Permutation

We chose to apply a bit permutation at the output of the S-box, to remove some fixed points in the DDT. More precisely, \(\chi\chi\) has exactly 8 differential transitions for which both the input and the output have only one active bit. The permutation was chosen to ensure there is no cycle of length shorter than 8 when iterating such transitions. Among all the bit permutations achieving this property, we selected one minimizing the cycles while looking as well at differential transitions \(2 \to 1\) and \(1 \to 2\).

<!-- PDF page 9 -->

#### 3.1.3 Choice of the linear layer

The linear diffusion layer of Megascon is designed to balance strong diffusion with efficient software implementation on wide words. A natural starting point is the linear layer used in Ascon, which relies on two rotations and two XOR operations per word. However, this structure proves insufficient in our setting: when extended to 256-bit rows, it diffuses too slowly across the state, requiring a large number of rounds to propagate differences. A straightforward extension to three rotations and three XORs would improve diffusion, but such a construction is not invertible due to the even-parity structure of the resulting linear mapping. For this reason, we adopt a design with four rotations and four XOR operations, ensuring invertibility while significantly improving the speed of diffusion.

From an implementation perspective, the design is tailored to modern software platforms. While there is no direct instruction to rotate a full 256-bit word, most architectures provide efficient instructions to rotate the four 64-bit lanes of a 256-bit register independently. In addition, instructions are available to permute or shuffle these 64-bit words at low cost. Our linear layer leverages exactly these primitives: rotations are applied within each 64-bit word, while cross-word diffusion is achieved through word permutations, leading to an efficient and regular bitsliced implementation.

Finally, the rotation parameters are carefully selected to maximize diffusion. We require all rotation offsets to be distinct in order to avoid structural symmetries and ensure good mixing. The parameters are then chosen through an extensive search, optimizing several criteria: fast propagation of differences (measured through saturation experiments), strong diffusion properties, and good resistance to clustering effects. In particular, we favor parameter sets that achieve near-optimal diffusion and exhibit the best collision-free behavior after a small number of rounds (typically four), which empirically correlates with good security margins.

## 4 Security Claims

We provide our security claims for the different variants of Megascon in Table 2. Basically, for all versions of Megascon, we claim that it is hard to find a collision with substantially less than \(2^{h/2}\) hash evaluations, and hard to find a (second-)preimage with substantially less than \(2^{h}\) hash evaluations, where \(h\) denotes the digest size.

## 5 Security Analysis

### 5.1 Theoretical Security Analysis

The mode of operation of Megascon-384, Megascon-512, Megascon-384-XOF, and Megascon-512-XOF is based on the sponge methodology proposed

<!-- PDF page 10 -->

**Table 2:** Security claims for recommended parameters of Megascon. For second preimage security spre., security is considered for challenge messages with up to \(2^{64}\) blocks (after padding).

| Requirement | Security in bits / Megascon -384 | Security in bits / Megascon -512 | Security in bits / Megascon -768 | Security in bits / Megascon -1024 | Security in bits / Megascon -384-XOF | Security in bits / Megascon -512-XOF |
| --- | --- | --- | --- | --- | --- | --- |
| Collision | 192 | 256 | 384 | 512 | \(\min(384, \ell/2)\) | \(\min(512, \ell/2)\) |
| Preimage | 384 | 512 | 768 | 1024 | \(\min(384, \ell)\) | \(\min(512, \ell)\) |
| 2nd preimage | 384 | 512 | 768 | 1024 | \(\min(384, \ell)\) | \(\min(512, \ell)\) |

by Bertoni et al. [5] and profits from the extensive literature on Sponges, particularly the results on its indifferentiability up to about \(2^{c/2}\) calls to the permutation or its inverse, where \(c\) is the capacity in bits [5].

The mode of operation of Megascon-768, Megascon-1024 is based on the feed-forward sponge methodology proposed by Guo et al. [9] and Sun et al. [15] with formal security proofs.

### 5.2 Practical Security Analysis

#### 5.2.1 Security against linear and differential cryptanalysis

As expected, the large state size of Megascon makes its analysis particularly challenging and opens several directions for future work. Despite significant efforts, we were not able to derive tight bounds on the probability or correlation of the best differential or linear trails even for three rounds.

To nevertheless gain insight into the diffusion properties of the permutation, we adopted a greedy search strategy. Starting from low-weight input differences, we iteratively construct trails by optimizing, at each round, the number of active S-boxes. While this approach does not guarantee optimality, it provides meaningful lower bounds on the number of active S-boxes over multiple rounds.

Using this method, the best trails we identified over 10 rounds involve 997 active S-boxes. Extending the search to 11 rounds, we were unable to find any trail with fewer than 1135 active S-boxes. These results strongly suggest that any differential characteristic over a sufficient number of rounds must involve a very large number of active S-boxes. Consequently, it appears highly unlikely that differential attacks could lead to collisions more efficiently than generic attacks.

#### 5.2.2 Meet-in-the-middle Attack

The Megascon permutation achieves full diffusion with 4 rounds, which guarantees that any bit non-linearly affects all bits after 4 rounds in the forward direction. According to Qin *et al.*'s MitM attack model on Sponge function [12] and the partial matching principle [13], the possible number of rounds for partial matching is (4-1)=3 rounds. The number of possible rounds for the initial structure is (4-1)=3 rounds. Then, the possible number of rounds used for

<!-- PDF page 11 -->

the MitM attack is estimated as (4-1)+(4-1)+1=7 rounds for Megascon-384, Megascon-512, Megascon-384-XOF, and Megascon-512-XOF that based on the sponge, leaving a security margin of 15-7=8 rounds.

For Megascon-768, Megascon-1024 based on on the feed-forward sponge, we evaluate the security against MitM attack following a framework of splice-and-cut technique [13], which is also adopted by the self-evaluation of SKINNY [2] and MIDORI [1]. The possible number of rounds for the partial matching [13] is estimated as (4-1)+(4-1)+1=7 rounds. The number of possible rounds for the initial structure is (4-1)=3 rounds. The splice-and-cut may extend the number of attack rounds up to the smaller number of full diffusion rounds minus one. Then, possible number of rounds used for MitM is 7+3+3=13 rounds, leaving a security margin of 16-13=3 rounds.

### 5.3 Quantum Analysis

Given a hash function with \(h\)-bit digest, the quantum preimage or 2nd preimage attacks should be not efficient than the Grover's algorithm [8], whose time complexities is \(2^{h/2}\). At CRYPTO 2022, Schrottenloher and Stevens Marc[14] proposed the quantum preimage attack by introducing the quantum MitM attack. The quantum attack leverages the valid MitM trails. However, as analyzed in Sect. 5.2.2, no MitM trails cover the full rounds of Megascon permutation. Therefore, there is no quantum MitM preimage attack on full Megascon.

The complexity of generic quantum collision-finding algorithms is highly dependent on the resources available to the adversary. Existing literature typically considers three scenarios, distinguished by the type and scale of memory and computing resources, each leading to different time–space tradeoffs.

- **Scenario 1.** Assuming a polynomial-size quantum computer with access to exponentially large quantum random access memory (qRAM), the BHT algorithm [6] achieves both time and qRAM complexity \(2^{h/3}\). While this setting yields optimal time complexity for generic quantum collision finding, the requirement for large-scale qRAM poses significant practical challenges.
- **Scenario 2.** In the absence of exponentially large quantum or classical memory, the quantum analogue of the parallel rho method [16, 4, 10] employs \(S\) quantum processors to achieve a time-space tradeoff of \(2^{h/2}/S\), making it suitable for memory-constrained settings with parallel quantum resources.
- **Scenario 3.** Allowing large classical memory while avoiding exponentially large qRAM, the CNS algorithm [7] finds collisions in time \(2^{2h/5}\) using \(2^{h/5}\) classical RAM, providing a balanced tradeoff between efficiency and resource availability.

According to our analysis in Sect. 5.2.1, there is no full-round differential trials which beat any of the three generic quantum collision attacks.

<!-- PDF page 12 -->

### 5.4 Randomness Analysis

We evaluate the randomness of the outputs using 15 statistical tests, including *MonoBitFrequencyTest*, *FrequencyWithinBlockTest*, *PokerTest*, *OverlappingTemplateMatchingTest*, *RunsTest*, *RunsDistributionTest*, *LongestRunOfOnesInABlockTest*, *BinaryDerivativeTest*, *AutocorrelationTest*, *MatrixRankTest*, *CumulativeTest*, *ApproximateEntropyTest*, *LinearComplexityTest*, *MaurerUniversalTest*, and *DiscreteFourierTransformTest*. For each test, the significance level is set to \(\alpha = 0.01\). A sequence is considered to pass a test if the corresponding \(p\)-value is greater than or equal to \(\alpha\). The detailed randomness analysis results are given in Section A.

Our experimental results show that, for all input types (random, high Hamming weight, and low Hamming weight), the outputs consistently satisfy this criterion across all tests. Consequently, the outputs are shown to pass all statistical randomness tests.

### 5.5 Resistance to Length Extension Attacks

Since we employ two hash constructions, namely the sponge and the feed-forward sponge structures, for different combinations of \(r\) and \(h\), we provide separate explanations for the resistance of each construction against length extension attacks.

1. `SPONGE`: For the sponge construction, resistance to length extension attacks relies on the fact that the inner part of the state remains hidden during the squeezing phase. In particular, only the outer part is released as output, while the \(c\)-bit inner part is never exposed to the adversary. As a result, the adversary cannot recover the full internal state, and thus cannot continue the computation to perform a length extension attack.
2. `F-SPONGE`: For the F-sponge construction, resistance to length extension attacks is ensured by a domain separation mechanism. As stated by [9], directly outputting the inner part may enable length-extension attacks. To prevent this, when the last padded message block \(M_s\) is XORed into the outer part of the state, a constant \(\mathbb{1} = 0^{c-1}\Vert 1\) is simultaneously XORed into the inner part.

Therefore, Megascon is resistant to length extension attacks.

## 6 Features

The main feature of Megascon is the balance of the security, performance and implement cost.

**High security margin.** Megascon adopts the sponge construction and Feed-forward Sponge construction which have a lot of security research and

<!-- PDF page 13 -->

rigorous security proofs. The permutation Megascon used also has rigorous security margin, *i.e.*, the limited active S-box numbers. Both of them ensure the security of Megascon.

**Performance.** Megascon adopts the Feed-forward Sponge construction for larger digest versions and has a relatively large rate ratio compared to classical sponge construction, which makes it to absorb more messages and achieve a high through output. It also can be greatly optimized by the vector registers and SIMD instructions in the modern CPU.

**Flexibility** All operations of the permutation used by Megascon can be implemented in a bit-slice fashion and can be computed in parallel. This makes it flexible to make a balance in the performance and costs.

**Innovativeness** Megascon adopts the sponge construction and the feed-forward Sponge construction for different length of digest. To support 1024 bits digest, there will be a very large state for popular hash mode sponge construction. To make the state smaller relatively, we choose the feed-forward Sponge construction for 768 and 1024 bit digests, keeping good performance and security at the same time. In the aspect of internal permutation, we design bit-slice and parallel friendly components in Ascon-like style to achieve good security and performance especially in modern CPUs which supporting SIMD instructions. The longer the vector register length, the better the algorithm performance.

## 7 Implementation

### 7.1 SIMD and Parallel implementation

Megascon is designed in a bit-slice fashion, and the main components can be implemented in parallel. For maximum parallelization, SIMD-based implementations yield better performance. The following functions are used in the SIMD implementation of Megascon.

#### 7.1.1 S-boxes

For software implementations, the substitution layer \(p_S\) is evaluated in a bit-sliced manner. Instead of applying the 8-bit S-box to each column independently, the same Boolean operations are applied to vector words. In this representation, the eight vectors \((\texttt{row[0]}, \ldots, \texttt{row[7]})\) contain the eight input bit planes of many S-box instances. Hence, one vectorized evaluation of the Boolean formulas defining the S-box computes many S-boxes in parallel.

In the SSE implementation, the Boolean operations are realized by vectorized XOR, AND-NOT, and NOT operations; see Listing 1.

**Listing 1:** SSE implementation of the bit-sliced S-box.

<!-- PDF page 14 -->

```c
static inline void chichi_sse_regs(Vec256_SSE row[8]) {
    Vec256_SSE x0 = row[0], x1 = row[1], x2 = row[2], x3 = row[3];
    Vec256_SSE x4 = row[4], x5 = row[5], x6 = row[6], x7 = row[7];

    row[BIT_PERM[0]] = xor256(x0, andnot256(x1, x2));
    row[BIT_PERM[1]] = xor256(x4, andnot256(x2, x0));
    row[BIT_PERM[2]] = xor256(x3, andnot256(x0, x1));
    row[BIT_PERM[3]] = xor256(not256(x1), andnot256(x4, not256(x5)));
    row[BIT_PERM[4]] = xor256(x2, andnot256(x5, x6));
    row[BIT_PERM[5]] = xor256(x5, andnot256(x6, x7));
    row[BIT_PERM[6]] = xor256(x6, andnot256(x7, x3));
    row[BIT_PERM[7]] = xor256(x7, andnot256(x3, x4));
}
```

The AVX2 implementation follows the same bit-sliced structure; see Listing 2. Since AVX2 does not provide a dedicated bitwise NOT instruction, the negation is implemented by XORing with an all-one vector.

**Listing 2:** AVX2 implementation of the bit-sliced S-box.

```c
static inline void chichi_avx2_regs(__m256i row[8]) {
    __m256i x0 = row[0], x1 = row[1], x2 = row[2], x3 = row[3];
    __m256i x4 = row[4], x5 = row[5], x6 = row[6], x7 = row[7];

    const __m256i all1 =
        _mm256_cmpeq_epi32(_mm256_setzero_si256(), _mm256_setzero_si256());

    row[BIT_PERM[0]] = _mm256_xor_si256(x0, _mm256_andnot_si256(x1, x2));
    row[BIT_PERM[1]] = _mm256_xor_si256(x4, _mm256_andnot_si256(x2, x0));
    row[BIT_PERM[2]] = _mm256_xor_si256(x3, _mm256_andnot_si256(x0, x1));

    __m256i nx1 = _mm256_xor_si256(x1, all1);
    __m256i nx5 = _mm256_xor_si256(x5, all1);
    row[BIT_PERM[3]] = _mm256_xor_si256(nx1, _mm256_andnot_si256(x4, nx5));

    row[BIT_PERM[4]] = _mm256_xor_si256(x2, _mm256_andnot_si256(x5, x6));
    row[BIT_PERM[5]] = _mm256_xor_si256(x5, _mm256_andnot_si256(x6, x7));
    row[BIT_PERM[6]] = _mm256_xor_si256(x6, _mm256_andnot_si256(x7, x3));
    row[BIT_PERM[7]] = _mm256_xor_si256(x7, _mm256_andnot_si256(x3, x4));
}
```

On processors supporting AVX-512 ternary-logic instructions, in particular AVX-512VL for 256-bit vectors, each three-input Boolean function can be evaluated by a single ternary-logic instruction. The corresponding AVX-512 implementation of the bit-sliced S-box is given in Listing 3. In this implementation, the immediate values `0xb4` and `0x1e` encode the Boolean functions \(c \oplus (\neg a \wedge b)\) and \(\neg c \oplus (\neg a \wedge \neg b)\), respectively.

<!-- PDF page 15 -->

**Listing 3:** AVX-512 implementation of the bit-sliced S-box using ternary logic.

```c
static inline __m256i chi3_avx512(__m256i a, __m256i b, __m256i c) {
    return _mm256_ternarylogic_epi64(a, b, c, 0xb4);
}

static inline __m256i chi3_special_avx512(__m256i a, __m256i b, __m256i c) {
    return _mm256_ternarylogic_epi64(a, b, c, 0x1e);
}

static inline void chichi_avx512_regs(__m256i row[8]) {
    __m256i x0 = row[0], x1 = row[1], x2 = row[2], x3 = row[3];
    __m256i x4 = row[4], x5 = row[5], x6 = row[6], x7 = row[7];

    row[BIT_PERM[0]] = chi3_avx512(x1, x2, x0);
    row[BIT_PERM[1]] = chi3_avx512(x2, x0, x4);
    row[BIT_PERM[2]] = chi3_avx512(x0, x1, x3);
    row[BIT_PERM[3]] = chi3_special_avx512(x4, x5, x1);
    row[BIT_PERM[4]] = chi3_avx512(x5, x6, x2);
    row[BIT_PERM[5]] = chi3_avx512(x6, x7, x5);
    row[BIT_PERM[6]] = chi3_avx512(x7, x3, x6);
    row[BIT_PERM[7]] = chi3_avx512(x3, x4, x7);
}
```

#### 7.1.2 Row-mix

In the SIMD implementation, the bit permutation layer \(p_\pi\) and the linear diffusion layer \(p_L\) are implemented together. Recall that \(p_\pi\) only permutes the eight bit-sliced rows, while \(p_L\) acts independently on each row. Therefore, instead of first computing all rows of \(p_L\) and then applying \(p_\pi\), we compute the linear diffusion of each row and directly store the result into its permuted destination.

More precisely, for each row \(i\), the implementation computes

\[
y_i = L_i(x_i),
\]

where \(L_i\) denotes the row-wise linear diffusion with rotation constants \((a_i, b_i, c_i, d_i)\). The result is then written to row \(\pi(i)\), namely

\[
\texttt{row}[\pi(i)] \leftarrow y_i.
\]

In this way, the row permutation and the row-wise linear diffusion are combined into a single row-mix step.

For a 256-bit SIMD vector

\[
x_i = x_{i,0} \Vert x_{i,1} \Vert x_{i,2} \Vert x_{i,3},
\]

the row-wise linear diffusion is implemented by forming three word-rotated copies of the vector and applying 64-bit rotations inside each word. The common SIMD implementation pattern is given in Listing 4.

<!-- PDF page 16 -->

**Listing 4:** Common SIMD implementation pattern of the row-mix operation.

```c
Vec256 row_mix_one(Vec256 x, unsigned a, unsigned b,
                   unsigned c, unsigned d) {
    Vec256 x1 = word_rot1(x);
    Vec256 x2 = word_rot2(x);
    Vec256 x3 = word_rot3(x);
    Vec256 xd = rotl64(x, d);

    return x ^ xd
            ^ rotl64(x1, a)
            ^ rotl64(x2, b)
            ^ rotl64(x3, c);
}
```

Here, `word_rot1`, `word_rot2`, and `word_rot3` cyclically rotate the four 64-bit words of the SIMD vector by one, two, and three positions, respectively, while `rotl64` applies a left rotation independently to each 64-bit word.

The SSE, AVX2, and AVX-512 implementations all follow this pattern. They differ only in the instruction-level realization of `word_rot1`, `word_rot2`, `word_rot3`, and `rotl64`. In particular, the AVX2 implementation uses 64-bit lane permutations with immediate values such as `0x39`, `0x4e`, and `0x93` to realize the three word rotations. The SSE and AVX-512 implementations use the corresponding shuffle or permutation routines available in those instruction sets.

#### 7.1.3 Round Constant

In the software implementation, the round constants are generated by applying a 64-bit mixing function to the round index. The generation procedure is given in Listing 5.

**Listing 5:** Generation of round constants.

```c
uint64_t round_constant(unsigned round) {
    uint64_t x = 0x9e3779b97f4a7c15 ^ (uint64_t)round;
    x ^= x >> 30;
    x *= 0xbf58476d1ce4e5b9;
    x ^= x >> 27;
    x *= 0x94d049bb133111eb;
    x ^= x >> 31;
    return x;
}
```

The 16 round constants generated by this procedure are listed in Table 3.

### 7.2 Resource-constrained Implementation

Since Megascon is designed in a bit-sliced fashion, the implementation is similar to the SIMD implementation in resource-constrained environments. The substitution layer \(p_S\) and bit permutation \(p_\pi\) are processed with several words

<!-- PDF page 17 -->

**Table 3:** 16 round constants generated by Listing 5.

| Round \(r\) | Round constant \(c_r\) |
| --- | --- |
| 0 | `0xe220a8397b1dcdaf` |
| 1 | `0xe4d971771b652c20` |
| 2 | `0x975835de1c9756ce` |
| 3 | `0x910a2dec89025cc1` |
| 4 | `0xc164bb7b2b9b3e3a` |
| 5 | `0x16b1cba95fc60262` |
| 6 | `0xf3203e9039f4a821` |
| 7 | `0xf75f04cbb5a1a1dd` |
| 8 | `0x9e5651b0ef953636` |
| 9 | `0x63cbe1e459320dd7` |
| 10 | `0x088712be8a582fca` |
| 11 | `0xaeaf52febe706064` |
| 12 | `0x6e73e372e2338aca` |
| 13 | `0x1d0b14e4db018fed` |
| 14 | `0xbd64a5d9adefe000` |
| 15 | `0x63033b0ca389c35a` |

and have no interference with each other. The only part that requires extra processing is the linear diffusion layer \(p_L\) operation, while there is already a lot of research such as [11] and it is not a very complex task.

### 7.3 Software Implementation Performance

We evaluate the software performance of Megascon on a server equipped with Intel(R) Xeon(R) Gold 6548N processors, with a maximum CPU frequency of 4.10 GHz. The operating system is Ubuntu 22.04 LTS. The implementation is single-threaded and compiled by GCC 11.4.0 with the `-O3` optimization option. Three instruction-set variants are tested: SSE, AVX2, and AVX-512. For comparison, we also evaluate SHA3-384 and SHA3-512 using the implementation from XKCP under the same platform and testing methodology.

For each parameter set, two types of messages are tested. The first test uses 1000-byte messages repeated 1,000,000 times (Table 4), and the second test uses 100 MB messages repeated 10 times (Table 5). Therefore, the total amount of processed data is 1000 MB in both tests. The average throughput is computed as the total number of processed bytes divided by the elapsed time.

### 7.4 Hardware

We evaluate the ASIC performance of Megascon using Synopsys Design Compiler with the NanGate 15 nm and NanGate 45 nm standard-cell libraries. The `SPONGE` structure is used for Megascon-384 and Megascon-512, and the `F-SPONGE` structure is used for Megascon-768 and Megascon-1024. The

<!-- PDF page 18 -->

**Table 4:** Software performance for 1000-byte messages on the Intel Xeon Gold 6548N platform. Throughput is given in MB/s.

| Algorithm | SSE | AVX2 | AVX-512 |
| --- | --- | --- | --- |
| Megascon-384 | 297.16 | 524.01 | 809.39 |
| Megascon-512 | 260.91 | 471.07 | 694.19 |
| Megascon-768 | 276.20 | 490.55 | 764.16 |
| Megascon-1024 | 217.91 | 383.49 | 611.15 |
| SHA3-384 | 274.12 | 291.66 | 402.72 |
| SHA3-512 | 201.00 | 207.07 | 290.51 |

**Table 5:** Software performance for 100 MB messages on the Intel Xeon Gold 6548N platform. Throughput is given in MB/s.

| Algorithm | SSE | AVX2 | AVX-512 |
| --- | --- | --- | --- |
| Megascon-384 | 347.46 | 621.03 | 1013.65 |
| Megascon-512 | 277.06 | 499.29 | 806.55 |
| Megascon-768 | 307.71 | 554.20 | 894.55 |
| Megascon-1024 | 242.84 | 437.02 | 702.58 |
| SHA3-384 | 316.19 | 309.67 | 443.25 |
| SHA3-512 | 219.00 | 214.62 | 307.50 |

throughput is calculated based on the corresponding rate and the number of cycles per message block. The results are shown in Tables 6 and 7.

## References

[1] Subhadeep Banik, Andrey Bogdanov, Takanori Isobe, Kyoji Shibutani, Harunaga Hiwatari, Toru Akishita, and Francesco Regazzoni. Midori: A block cipher for low energy. In *International Conference on the Theory and Application of Cryptology and Information Security*, pages 411–436. Springer, 2015.

[2] Christof Beierle, Jérémy Jean, Stefan Kölbl, Gregor Leander, Amir Moradi, Thomas Peyrin, Yu Sasaki, Pascal Sasdrich, and Siang Meng Sim. The skinny family of block ciphers and its low-latency variant mantis. In *Annual international cryptology conference*, pages 123–153. Springer, 2016.

[3] Yanis Belkheyar, Patrick Derbez, Shibam Ghosh, Gregor Leander, Silvia Mella, Léo Perrin, Shahram Rasoolzadeh, Lukas Stennes, Siwei Sun, Gilles Van Assche, and Damian Vizár. Chilow and chichi: New constructions for code encryption. In Serge Fehr and Pierre-Alain Fouque, editors, *Advances in Cryptology - EUROCRYPT 2025 - 44th Annual International Conference on the Theory and Applications of Cryptographic Techniques, Madrid, Spain, May 4-8, 2025, Proceedings, Part I*, Lecture Notes in Computer Science, pages 212–243. Springer, 2025.

<!-- PDF page 19 -->

**Table 6:** ASIC synthesis results of Megascon on the NanGate 15 nm library.

| Algorithm | Structure | Critical Path | Area | Cycles/block | Throughput |
| --- | --- | --- | --- | --- | --- |
| Megascon-384 | `SPONGE` | 68.45 ps | 11764.33 \(\mu\mathrm{m}^2\) | 15 | 1246.7 Gbps |
| Megascon-512 | `SPONGE` | 68.45 ps | 11764.33 \(\mu\mathrm{m}^2\) | 15 | 997.4 Gbps |
| Megascon-768 | `F-SPONGE` | 72.39 ps | 14889.37 \(\mu\mathrm{m}^2\) | 16 | 1049.8 Gbps |
| Megascon-1024 | `F-SPONGE` | 72.39 ps | 14889.37 \(\mu\mathrm{m}^2\) | 16 | 828.8 Gbps |

**Table 7:** ASIC synthesis results of Megascon on the NanGate 45 nm library.

| Algorithm | Structure | Critical Path | Area | Cycles/block | Throughput |
| --- | --- | --- | --- | --- | --- |
| Megascon-384 | `SPONGE` | 0.647 ns | 47902.34 \(\mu\mathrm{m}^2\) | 15 | 131.96 Gbps |
| Megascon-512 | `SPONGE` | 0.647 ns | 47902.34 \(\mu\mathrm{m}^2\) | 15 | 105.57 Gbps |
| Megascon-768 | `F-SPONGE` | 0.720 ns | 59552.35 \(\mu\mathrm{m}^2\) | 16 | 105.53 Gbps |
| Megascon-1024 | `F-SPONGE` | 0.720 ns | 59552.35 \(\mu\mathrm{m}^2\) | 16 | 83.31 Gbps |

[4] Daniel J Bernstein. Cost analysis of hash collisions: Will quantum computers make sharcs obsolete. *SHARCS*, 9:105, 2009.

[5] Guido Bertoni, Joan Daemen, Michaël Peeters, and Gilles Van Assche. Sponge functions. In *ECRYPT hash workshop*, volume 2007, 2007.

[6] Gilles Brassard, Peter Høyer, and Alain Tapp. Quantum cryptanalysis of hash and claw-free functions. In *LATIN 1998*, pages 163–169. Springer, 1998.

[7] André Chailloux, María Naya-Plasencia, and André Schrottenloher. An efficient quantum collision search algorithm and implications on symmetric cryptography. In *ASIACRYPT 2017*, volume 10625, pages 211–240. Springer, 2017.

[8] Lov K Grover. A fast quantum mechanical algorithm for database search. In *Proceedings of the twenty-eighth annual ACM symposium on Theory of computing*, pages 212–219, 1996.

[9] Chun Guo, Kai Hu, Yanhong Fan, Yong Fu, and Meiqin Wang. Adding feeding forward back to the sponge construction. Cryptology ePrint Archive, Paper 2025/1006, 2025.

[10] Akinori Hosoyamada and Yu Sasaki. Finding hash collisions with quantum computers by using differential trails with smaller probability than birthday bound. In *EUROCRYPT 2020*, pages 249–279. Springer, 2020.

[11] Junhao Huang, Alexandre Adomnicăi, Jipeng Zhang, Wangchen Dai, Yao Liu, Ray CC Cheung, Çetin Kaya Koç, and Donglong Chen. Revisiting keccak and dilithium implementations on armv7-m. *IACR Transactions on Cryptographic Hardware and Embedded Systems*, 2024(2):1–24, 2024.

<!-- PDF page 20 -->

[12] Lingyue Qin, Jialiang Hua, Xiaoyang Dong, Hailun Yan, and Xiaoyun Wang. Meet-in-the-middle preimage attacks on sponge-based hashing. In *Annual International Conference on the Theory and Applications of Cryptographic Techniques*, pages 158–188. Springer, 2023.

[13] Yu Sasaki and Kazumaro Aoki. Finding preimages in full md5 faster than exhaustive search. In *Annual International Conference on the Theory and Applications of Cryptographic Techniques*, pages 134–152. Springer, 2009.

[14] André Schrottenloher and Marc Stevens. Simplified mitm modeling for permutations: New (quantum) attacks. In *Annual International Cryptology Conference*, pages 717–747. Springer, 2022.

[15] Siwei Sun, Shun Li, Zhiyu Zhang, Charlotte Lefevre, Bart Mennink, Zhen Qin, and Dengguo Feng. Permutation-based hashing with stronger (second) preimage resistance - application to hash-based signature schemes. Cryptology ePrint Archive, Paper 2025/963, 2025.

[16] Paul C Van Oorschot and Michael J Wiener. Parallel collision search with cryptanalytic applications. *Journal of cryptology*, 12(1):1–28, 1999.

<!-- PDF page 21 -->

## A Randomness Analysis Result

**Table 8:** GMT 0005-2021 Randomness Test Results of MOZI-384 with fully random input

| Test Item | Passed Samples | Failed Samples |
| --- | --- | --- |
| \(MonoBitFrequencyTest\) | 990 | 10 |
| \(FrequencyWithinBlockTest\ (m = 10000)\) | 989 | 11 |
| \(PokerTest\ (m = 4)\) | 991 | 9 |
| \(PokerTest\ (m = 8)\) | 988 | 12 |
| \(OverlappingTemplateMatchingTest\ (m = 3, \text{P1})\) | 988 | 12 |
| \(OverlappingTemplateMatchingTest\ (m = 3, \text{P2})\) | 991 | 9 |
| \(OverlappingTemplateMatchingTest\ (m = 5, \text{P1})\) | 984 | 16 |
| \(OverlappingTemplateMatchingTest\ (m = 5, \text{P2})\) | 989 | 11 |
| \(RunsTest\) | 987 | 13 |
| \(RunsDistributionTest\) | 990 | 10 |
| \(LongestRunOfOnesInABlockTest\ (m = 10000, \text{1-run})\) | 985 | 15 |
| \(LongestRunOfOnesInABlockTest\ (m = 10000, \text{0-run})\) | 995 | 5 |
| \(BinaryDerivativeTest\ (k = 3)\) | 986 | 14 |
| \(BinaryDerivativeTest\ (k = 7)\) | 982 | 18 |
| \(AutocorrelationTest\ (d = 1)\) | 987 | 13 |
| \(AutocorrelationTest\ (d = 2)\) | 994 | 6 |
| \(AutocorrelationTest\ (d = 8)\) | 989 | 11 |
| \(AutocorrelationTest\ (d = 16)\) | 989 | 11 |
| \(MatrixRankTest\) | 992 | 8 |
| \(CumulativeTest\) (Forward) | 986 | 14 |
| \(CumulativeTest\) (Backward) | 989 | 11 |
| \(ApproximateEntropyTest\ (m = 2)\) | 988 | 12 |
| \(ApproximateEntropyTest\ (m = 5)\) | 983 | 17 |
| \(LinearComplexityTest\ (m = 500)\) | 990 | 10 |
| \(LinearComplexityTest\ (m = 1000)\) | 990 | 10 |
| \(MaurerUniversalTest\ (L = 7, Q = 1280)\) | 985 | 15 |
| \(DiscreteFourierTransformTest\) | 989 | 11 |

<!-- PDF page 22 -->

**Table 9:** GMT 0005-2021 Randomness Test Results of MOZI-384 with high Hamming weight random input

| Test Item | Passed Samples | Failed Samples |
| --- | --- | --- |
| \(MonoBitFrequencyTest\) | 989 | 11 |
| \(FrequencyWithinBlockTest\ (m = 10000)\) | 991 | 9 |
| \(PokerTest\ (m = 4)\) | 991 | 9 |
| \(PokerTest\ (m = 8)\) | 990 | 10 |
| \(OverlappingTemplateMatchingTest\ (m = 3, \text{P1})\) | 986 | 14 |
| \(OverlappingTemplateMatchingTest\ (m = 3, \text{P2})\) | 988 | 12 |
| \(OverlappingTemplateMatchingTest\ (m = 5, \text{P1})\) | 992 | 8 |
| \(OverlappingTemplateMatchingTest\ (m = 5, \text{P2})\) | 992 | 8 |
| \(RunsTest\) | 989 | 11 |
| \(RunsDistributionTest\) | 994 | 6 |
| \(LongestRunOfOnesInABlockTest\ (m = 10000, \text{1-run})\) | 993 | 7 |
| \(LongestRunOfOnesInABlockTest\ (m = 10000, \text{0-run})\) | 991 | 9 |
| \(BinaryDerivativeTest\ (k = 3)\) | 987 | 13 |
| \(BinaryDerivativeTest\ (k = 7)\) | 984 | 16 |
| \(AutocorrelationTest\ (d = 1)\) | 989 | 11 |
| \(AutocorrelationTest\ (d = 2)\) | 989 | 11 |
| \(AutocorrelationTest\ (d = 8)\) | 986 | 14 |
| \(AutocorrelationTest\ (d = 16)\) | 991 | 9 |
| \(MatrixRankTest\) | 995 | 5 |
| \(CumulativeTest\) (Forward) | 992 | 8 |
| \(CumulativeTest\) (Backward) | 989 | 11 |
| \(ApproximateEntropyTest\ (m = 2)\) | 986 | 14 |
| \(ApproximateEntropyTest\ (m = 5)\) | 995 | 5 |
| \(LinearComplexityTest\ (m = 500)\) | 989 | 11 |
| \(LinearComplexityTest\ (m = 1000)\) | 991 | 9 |
| \(MaurerUniversalTest\ (L = 7, Q = 1280)\) | 988 | 12 |
| \(DiscreteFourierTransformTest\) | 985 | 15 |

<!-- PDF page 23 -->

**Table 10:** GMT 0005-2021 Randomness Test Results of MOZI-384 with low Hamming weight random input

| Test Item | Passed Samples | Failed Samples |
| --- | --- | --- |
| \(MonoBitFrequencyTest\) | 992 | 8 |
| \(FrequencyWithinBlockTest\ (m = 10000)\) | 987 | 13 |
| \(PokerTest\ (m = 4)\) | 992 | 8 |
| \(PokerTest\ (m = 8)\) | 986 | 14 |
| \(OverlappingTemplateMatchingTest\ (m = 3, \text{P1})\) | 993 | 7 |
| \(OverlappingTemplateMatchingTest\ (m = 3, \text{P2})\) | 992 | 8 |
| \(OverlappingTemplateMatchingTest\ (m = 5, \text{P1})\) | 986 | 14 |
| \(OverlappingTemplateMatchingTest\ (m = 5, \text{P2})\) | 987 | 13 |
| \(RunsTest\) | 991 | 9 |
| \(RunsDistributionTest\) | 988 | 12 |
| \(LongestRunOfOnesInABlockTest\ (m = 10000, \text{1-run})\) | 995 | 5 |
| \(LongestRunOfOnesInABlockTest\ (m = 10000, \text{0-run})\) | 992 | 8 |
| \(BinaryDerivativeTest\ (k = 3)\) | 989 | 11 |
| \(BinaryDerivativeTest\ (k = 7)\) | 991 | 9 |
| \(AutocorrelationTest\ (d = 1)\) | 991 | 9 |
| \(AutocorrelationTest\ (d = 2)\) | 994 | 6 |
| \(AutocorrelationTest\ (d = 8)\) | 993 | 7 |
| \(AutocorrelationTest\ (d = 16)\) | 995 | 5 |
| \(MatrixRankTest\) | 987 | 13 |
| \(CumulativeTest\) (Forward) | 994 | 6 |
| \(CumulativeTest\) (Backward) | 990 | 10 |
| \(ApproximateEntropyTest\ (m = 2)\) | 993 | 7 |
| \(ApproximateEntropyTest\ (m = 5)\) | 992 | 8 |
| \(LinearComplexityTest\ (m = 500)\) | 996 | 4 |
| \(LinearComplexityTest\ (m = 1000)\) | 993 | 7 |
| \(MaurerUniversalTest\ (L = 7, Q = 1280)\) | 982 | 18 |
| \(DiscreteFourierTransformTest\) | 991 | 9 |

<!-- PDF page 24 -->

**Table 11:** GMT 0005-2021 Randomness Test Results of MOZI-512 with fully random input

| Test Item | Passed Samples | Failed Samples |
| --- | --- | --- |
| \(MonoBitFrequencyTest\) | 991 | 9 |
| \(FrequencyWithinBlockTest\ (m = 10000)\) | 990 | 10 |
| \(PokerTest\ (m = 4)\) | 994 | 6 |
| \(PokerTest\ (m = 8)\) | 987 | 13 |
| \(OverlappingTemplateMatchingTest\ (m = 3, \text{P1})\) | 995 | 5 |
| \(OverlappingTemplateMatchingTest\ (m = 3, \text{P2})\) | 993 | 7 |
| \(OverlappingTemplateMatchingTest\ (m = 5, \text{P1})\) | 988 | 12 |
| \(OverlappingTemplateMatchingTest\ (m = 5, \text{P2})\) | 991 | 9 |
| \(RunsTest\) | 989 | 11 |
| \(RunsDistributionTest\) | 991 | 9 |
| \(LongestRunOfOnesInABlockTest\ (m = 10000, \text{1-run})\) | 986 | 14 |
| \(LongestRunOfOnesInABlockTest\ (m = 10000, \text{0-run})\) | 991 | 9 |
| \(BinaryDerivativeTest\ (k = 3)\) | 988 | 12 |
| \(BinaryDerivativeTest\ (k = 7)\) | 989 | 11 |
| \(AutocorrelationTest\ (d = 1)\) | 989 | 11 |
| \(AutocorrelationTest\ (d = 2)\) | 996 | 4 |
| \(AutocorrelationTest\ (d = 8)\) | 993 | 7 |
| \(AutocorrelationTest\ (d = 16)\) | 989 | 11 |
| \(MatrixRankTest\) | 993 | 7 |
| \(CumulativeTest\) (Forward) | 985 | 15 |
| \(CumulativeTest\) (Backward) | 991 | 9 |
| \(ApproximateEntropyTest\ (m = 2)\) | 995 | 5 |
| \(ApproximateEntropyTest\ (m = 5)\) | 987 | 13 |
| \(LinearComplexityTest\ (m = 500)\) | 991 | 9 |
| \(LinearComplexityTest\ (m = 1000)\) | 991 | 9 |
| \(MaurerUniversalTest\ (L = 7, Q = 1280)\) | 990 | 10 |
| \(DiscreteFourierTransformTest\) | 987 | 13 |

<!-- PDF page 25 -->

**Table 12:** GMT 0005-2021 Randomness Test Results of MOZI-512 with high Hamming weight random input

| Test Item | Passed Samples | Failed Samples |
| --- | --- | --- |
| \(\mathit{MonoBitFrequencyTest}\) | 991 | 9 |
| \(\mathit{FrequencyWithinBlockTest}\ (m = 10000)\) | 992 | 8 |
| \(\mathit{PokerTest}\ (m = 4)\) | 995 | 5 |
| \(\mathit{PokerTest}\ (m = 8)\) | 986 | 14 |
| \(\mathit{OverlappingTemplateMatchingTest}\ (m = 3,\ \mathrm{P}1)\) | 992 | 8 |
| \(\mathit{OverlappingTemplateMatchingTest}\ (m = 3,\ \mathrm{P}2)\) | 990 | 10 |
| \(\mathit{OverlappingTemplateMatchingTest}\ (m = 5,\ \mathrm{P}1)\) | 992 | 8 |
| \(\mathit{OverlappingTemplateMatchingTest}\ (m = 5,\ \mathrm{P}2)\) | 990 | 10 |
| \(\mathit{RunsTest}\) | 982 | 18 |
| \(\mathit{RunsDistributionTest}\) | 992 | 8 |
| \(\mathit{LongestRunOfOnesInABlockTest}\ (m = 10000, \text{1-run})\) | 995 | 5 |
| \(\mathit{LongestRunOfOnesInABlockTest}\ (m = 10000, \text{0-run})\) | 989 | 11 |
| \(\mathit{BinaryDerivativeTest}\ (k = 3)\) | 988 | 12 |
| \(\mathit{BinaryDerivativeTest}\ (k = 7)\) | 990 | 10 |
| \(\mathit{AutocorrelationTest}\ (d = 1)\) | 982 | 18 |
| \(\mathit{AutocorrelationTest}\ (d = 2)\) | 994 | 6 |
| \(\mathit{AutocorrelationTest}\ (d = 8)\) | 988 | 12 |
| \(\mathit{AutocorrelationTest}\ (d = 16)\) | 990 | 10 |
| \(\mathit{MatrixRankTest}\) | 987 | 13 |
| \(\mathit{CumulativeTest}\) (Forward) | 990 | 10 |
| \(\mathit{CumulativeTest}\) (Backward) | 989 | 11 |
| \(\mathit{ApproximateEntropyTest}\ (m = 2)\) | 992 | 8 |
| \(\mathit{ApproximateEntropyTest}\ (m = 5)\) | 989 | 11 |
| \(\mathit{LinearComplexityTest}\ (m = 500)\) | 989 | 11 |
| \(\mathit{LinearComplexityTest}\ (m = 1000)\) | 990 | 10 |
| \(\mathit{MaurerUniversalTest}\ (L = 7, Q = 1280)\) | 989 | 11 |
| \(\mathit{DiscreteFourierTransformTest}\) | 990 | 10 |

<!-- PDF page 26 -->

**Table 13:** GMT 0005-2021 Randomness Test Results of MOZI-512 with low Hamming weight random input

| Test Item | Passed Samples | Failed Samples |
| --- | --- | --- |
| \(\mathit{MonoBitFrequencyTest}\) | 988 | 12 |
| \(\mathit{FrequencyWithinBlockTest}\ (m = 10000)\) | 986 | 14 |
| \(\mathit{PokerTest}\ (m = 4)\) | 992 | 8 |
| \(\mathit{PokerTest}\ (m = 8)\) | 987 | 13 |
| \(\mathit{OverlappingTemplateMatchingTest}\ (m = 3,\ \mathrm{P}1)\) | 994 | 6 |
| \(\mathit{OverlappingTemplateMatchingTest}\ (m = 3,\ \mathrm{P}2)\) | 992 | 8 |
| \(\mathit{OverlappingTemplateMatchingTest}\ (m = 5,\ \mathrm{P}1)\) | 994 | 6 |
| \(\mathit{OverlappingTemplateMatchingTest}\ (m = 5,\ \mathrm{P}2)\) | 991 | 9 |
| \(\mathit{RunsTest}\) | 988 | 12 |
| \(\mathit{RunsDistributionTest}\) | 988 | 12 |
| \(\mathit{LongestRunOfOnesInABlockTest}\ (m = 10000, \text{1-run})\) | 993 | 7 |
| \(\mathit{LongestRunOfOnesInABlockTest}\ (m = 10000, \text{0-run})\) | 988 | 12 |
| \(\mathit{BinaryDerivativeTest}\ (k = 3)\) | 988 | 12 |
| \(\mathit{BinaryDerivativeTest}\ (k = 7)\) | 992 | 8 |
| \(\mathit{AutocorrelationTest}\ (d = 1)\) | 988 | 12 |
| \(\mathit{AutocorrelationTest}\ (d = 2)\) | 990 | 10 |
| \(\mathit{AutocorrelationTest}\ (d = 8)\) | 989 | 11 |
| \(\mathit{AutocorrelationTest}\ (d = 16)\) | 993 | 7 |
| \(\mathit{MatrixRankTest}\) | 990 | 10 |
| \(\mathit{CumulativeTest}\) (Forward) | 988 | 12 |
| \(\mathit{CumulativeTest}\) (Backward) | 986 | 14 |
| \(\mathit{ApproximateEntropyTest}\ (m = 2)\) | 994 | 6 |
| \(\mathit{ApproximateEntropyTest}\ (m = 5)\) | 994 | 6 |
| \(\mathit{LinearComplexityTest}\ (m = 500)\) | 995 | 5 |
| \(\mathit{LinearComplexityTest}\ (m = 1000)\) | 991 | 9 |
| \(\mathit{MaurerUniversalTest}\ (L = 7, Q = 1280)\) | 988 | 12 |
| \(\mathit{DiscreteFourierTransformTest}\) | 988 | 12 |

<!-- PDF page 27 -->

**Table 14:** GMT 0005-2021 Randomness Test Results of MOZI-768 with fully random input

| Test Item | Passed Samples | Failed Samples |
| --- | --- | --- |
| \(\mathit{MonoBitFrequencyTest}\) | 990 | 10 |
| \(\mathit{FrequencyWithinBlockTest}\ (m = 10000)\) | 989 | 11 |
| \(\mathit{PokerTest}\ (m = 4)\) | 992 | 8 |
| \(\mathit{PokerTest}\ (m = 8)\) | 995 | 5 |
| \(\mathit{OverlappingTemplateMatchingTest}\ (m = 3,\ \mathrm{P}1)\) | 992 | 8 |
| \(\mathit{OverlappingTemplateMatchingTest}\ (m = 3,\ \mathrm{P}2)\) | 990 | 10 |
| \(\mathit{OverlappingTemplateMatchingTest}\ (m = 5,\ \mathrm{P}1)\) | 995 | 5 |
| \(\mathit{OverlappingTemplateMatchingTest}\ (m = 5,\ \mathrm{P}2)\) | 989 | 11 |
| \(\mathit{RunsTest}\) | 990 | 10 |
| \(\mathit{RunsDistributionTest}\) | 991 | 9 |
| \(\mathit{LongestRunOfOnesInABlockTest}\ (m = 10000, \text{1-run})\) | 987 | 13 |
| \(\mathit{LongestRunOfOnesInABlockTest}\ (m = 10000, \text{0-run})\) | 989 | 11 |
| \(\mathit{BinaryDerivativeTest}\ (k = 3)\) | 991 | 9 |
| \(\mathit{BinaryDerivativeTest}\ (k = 7)\) | 994 | 6 |
| \(\mathit{AutocorrelationTest}\ (d = 1)\) | 990 | 10 |
| \(\mathit{AutocorrelationTest}\ (d = 2)\) | 993 | 7 |
| \(\mathit{AutocorrelationTest}\ (d = 8)\) | 990 | 10 |
| \(\mathit{AutocorrelationTest}\ (d = 16)\) | 992 | 8 |
| \(\mathit{MatrixRankTest}\) | 986 | 14 |
| \(\mathit{CumulativeTest}\) (Forward) | 992 | 8 |
| \(\mathit{CumulativeTest}\) (Backward) | 993 | 7 |
| \(\mathit{ApproximateEntropyTest}\ (m = 2)\) | 992 | 8 |
| \(\mathit{ApproximateEntropyTest}\ (m = 5)\) | 992 | 8 |
| \(\mathit{LinearComplexityTest}\ (m = 500)\) | 988 | 12 |
| \(\mathit{LinearComplexityTest}\ (m = 1000)\) | 985 | 15 |
| \(\mathit{MaurerUniversalTest}\ (L = 7, Q = 1280)\) | 992 | 8 |
| \(\mathit{DiscreteFourierTransformTest}\) | 987 | 13 |

<!-- PDF page 28 -->

**Table 15:** GMT 0005-2021 Randomness Test Results of MOZI-768 with high Hamming weight random input

| Test Item | Passed Samples | Failed Samples |
| --- | --- | --- |
| \(\mathit{MonoBitFrequencyTest}\) | 988 | 12 |
| \(\mathit{FrequencyWithinBlockTest}\ (m = 10000)\) | 988 | 12 |
| \(\mathit{PokerTest}\ (m = 4)\) | 982 | 18 |
| \(\mathit{PokerTest}\ (m = 8)\) | 988 | 12 |
| \(\mathit{OverlappingTemplateMatchingTest}\ (m = 3,\ \mathrm{P}1)\) | 993 | 7 |
| \(\mathit{OverlappingTemplateMatchingTest}\ (m = 3,\ \mathrm{P}2)\) | 995 | 5 |
| \(\mathit{OverlappingTemplateMatchingTest}\ (m = 5,\ \mathrm{P}1)\) | 991 | 9 |
| \(\mathit{OverlappingTemplateMatchingTest}\ (m = 5,\ \mathrm{P}2)\) | 989 | 11 |
| \(\mathit{RunsTest}\) | 985 | 15 |
| \(\mathit{RunsDistributionTest}\) | 988 | 12 |
| \(\mathit{LongestRunOfOnesInABlockTest}\ (m = 10000, \text{1-run})\) | 986 | 14 |
| \(\mathit{LongestRunOfOnesInABlockTest}\ (m = 10000, \text{0-run})\) | 992 | 8 |
| \(\mathit{BinaryDerivativeTest}\ (k = 3)\) | 994 | 6 |
| \(\mathit{BinaryDerivativeTest}\ (k = 7)\) | 990 | 10 |
| \(\mathit{AutocorrelationTest}\ (d = 1)\) | 985 | 15 |
| \(\mathit{AutocorrelationTest}\ (d = 2)\) | 989 | 11 |
| \(\mathit{AutocorrelationTest}\ (d = 8)\) | 989 | 11 |
| \(\mathit{AutocorrelationTest}\ (d = 16)\) | 996 | 4 |
| \(\mathit{MatrixRankTest}\) | 989 | 11 |
| \(\mathit{CumulativeTest}\) (Forward) | 987 | 13 |
| \(\mathit{CumulativeTest}\) (Backward) | 988 | 12 |
| \(\mathit{ApproximateEntropyTest}\ (m = 2)\) | 992 | 8 |
| \(\mathit{ApproximateEntropyTest}\ (m = 5)\) | 992 | 8 |
| \(\mathit{LinearComplexityTest}\ (m = 500)\) | 991 | 9 |
| \(\mathit{LinearComplexityTest}\ (m = 1000)\) | 995 | 5 |
| \(\mathit{MaurerUniversalTest}\ (L = 7, Q = 1280)\) | 985 | 15 |
| \(\mathit{DiscreteFourierTransformTest}\) | 982 | 18 |

<!-- PDF page 29 -->

**Table 16:** GMT 0005-2021 Randomness Test Results of MOZI-768 with low Hamming weight random input

| Test Item | Passed Samples | Failed Samples |
| --- | --- | --- |
| \(\mathit{MonoBitFrequencyTest}\) | 994 | 6 |
| \(\mathit{FrequencyWithinBlockTest}\ (m = 10000)\) | 988 | 12 |
| \(\mathit{PokerTest}\ (m = 4)\) | 993 | 7 |
| \(\mathit{PokerTest}\ (m = 8)\) | 990 | 10 |
| \(\mathit{OverlappingTemplateMatchingTest}\ (m = 3,\ \mathrm{P}1)\) | 995 | 5 |
| \(\mathit{OverlappingTemplateMatchingTest}\ (m = 3,\ \mathrm{P}2)\) | 996 | 4 |
| \(\mathit{OverlappingTemplateMatchingTest}\ (m = 5,\ \mathrm{P}1)\) | 995 | 5 |
| \(\mathit{OverlappingTemplateMatchingTest}\ (m = 5,\ \mathrm{P}2)\) | 997 | 3 |
| \(\mathit{RunsTest}\) | 989 | 11 |
| \(\mathit{RunsDistributionTest}\) | 987 | 13 |
| \(\mathit{LongestRunOfOnesInABlockTest}\ (m = 10000, \text{1-run})\) | 989 | 11 |
| \(\mathit{LongestRunOfOnesInABlockTest}\ (m = 10000, \text{0-run})\) | 994 | 6 |
| \(\mathit{BinaryDerivativeTest}\ (k = 3)\) | 991 | 9 |
| \(\mathit{BinaryDerivativeTest}\ (k = 7)\) | 985 | 15 |
| \(\mathit{AutocorrelationTest}\ (d = 1)\) | 989 | 11 |
| \(\mathit{AutocorrelationTest}\ (d = 2)\) | 997 | 3 |
| \(\mathit{AutocorrelationTest}\ (d = 8)\) | 986 | 14 |
| \(\mathit{AutocorrelationTest}\ (d = 16)\) | 994 | 6 |
| \(\mathit{MatrixRankTest}\) | 990 | 10 |
| \(\mathit{CumulativeTest}\) (Forward) | 992 | 8 |
| \(\mathit{CumulativeTest}\) (Backward) | 991 | 9 |
| \(\mathit{ApproximateEntropyTest}\ (m = 2)\) | 995 | 5 |
| \(\mathit{ApproximateEntropyTest}\ (m = 5)\) | 995 | 5 |
| \(\mathit{LinearComplexityTest}\ (m = 500)\) | 991 | 9 |
| \(\mathit{LinearComplexityTest}\ (m = 1000)\) | 988 | 12 |
| \(\mathit{MaurerUniversalTest}\ (L = 7, Q = 1280)\) | 991 | 9 |
| \(\mathit{DiscreteFourierTransformTest}\) | 989 | 11 |

<!-- PDF page 30 -->

**Table 17:** GMT 0005-2021 Randomness Test Results of MOZI-1024 with high Hamming weight random input

| Test Item | Passed Samples | Failed Samples |
| --- | --- | --- |
| \(\mathit{MonoBitFrequencyTest}\) | 993 | 7 |
| \(\mathit{FrequencyWithinBlockTest}\ (m = 10000)\) | 990 | 10 |
| \(\mathit{PokerTest}\ (m = 4)\) | 991 | 9 |
| \(\mathit{PokerTest}\ (m = 8)\) | 988 | 12 |
| \(\mathit{OverlappingTemplateMatchingTest}\ (m = 3,\ \mathrm{P}1)\) | 990 | 10 |
| \(\mathit{OverlappingTemplateMatchingTest}\ (m = 3,\ \mathrm{P}2)\) | 990 | 10 |
| \(\mathit{OverlappingTemplateMatchingTest}\ (m = 5,\ \mathrm{P}1)\) | 990 | 10 |
| \(\mathit{OverlappingTemplateMatchingTest}\ (m = 5,\ \mathrm{P}2)\) | 992 | 8 |
| \(\mathit{RunsTest}\) | 992 | 8 |
| \(\mathit{RunsDistributionTest}\) | 993 | 7 |
| \(\mathit{LongestRunOfOnesInABlockTest}\ (m = 10000, \text{1-run})\) | 988 | 12 |
| \(\mathit{LongestRunOfOnesInABlockTest}\ (m = 10000, \text{0-run})\) | 981 | 19 |
| \(\mathit{BinaryDerivativeTest}\ (k = 3)\) | 988 | 12 |
| \(\mathit{BinaryDerivativeTest}\ (k = 7)\) | 990 | 10 |
| \(\mathit{AutocorrelationTest}\ (d = 1)\) | 992 | 8 |
| \(\mathit{AutocorrelationTest}\ (d = 2)\) | 989 | 11 |
| \(\mathit{AutocorrelationTest}\ (d = 8)\) | 988 | 12 |
| \(\mathit{AutocorrelationTest}\ (d = 16)\) | 989 | 11 |
| \(\mathit{MatrixRankTest}\) | 991 | 9 |
| \(\mathit{CumulativeTest}\) (Forward) | 993 | 7 |
| \(\mathit{CumulativeTest}\) (Backward) | 995 | 5 |
| \(\mathit{ApproximateEntropyTest}\ (m = 2)\) | 990 | 10 |
| \(\mathit{ApproximateEntropyTest}\ (m = 5)\) | 997 | 3 |
| \(\mathit{LinearComplexityTest}\ (m = 500)\) | 986 | 14 |
| \(\mathit{LinearComplexityTest}\ (m = 1000)\) | 991 | 9 |
| \(\mathit{MaurerUniversalTest}\ (L = 7, Q = 1280)\) | 990 | 10 |
| \(\mathit{DiscreteFourierTransformTest}\) | 988 | 12 |

<!-- PDF page 31 -->

**Table 18:** GMT 0005-2021 Randomness Test Results of MOZI-1024 with low Hamming weight random input

| Test Item | Passed Samples | Failed Samples |
| --- | --- | --- |
| \(\mathit{MonoBitFrequencyTest}\) | 989 | 11 |
| \(\mathit{FrequencyWithinBlockTest}\ (m = 10000)\) | 991 | 9 |
| \(\mathit{PokerTest}\ (m = 4)\) | 989 | 11 |
| \(\mathit{PokerTest}\ (m = 8)\) | 994 | 6 |
| \(\mathit{OverlappingTemplateMatchingTest}\ (m = 3,\ \mathrm{P}1)\) | 991 | 9 |
| \(\mathit{OverlappingTemplateMatchingTest}\ (m = 3,\ \mathrm{P}2)\) | 988 | 12 |
| \(\mathit{OverlappingTemplateMatchingTest}\ (m = 5,\ \mathrm{P}1)\) | 989 | 11 |
| \(\mathit{OverlappingTemplateMatchingTest}\ (m = 5,\ \mathrm{P}2)\) | 990 | 10 |
| \(\mathit{RunsTest}\) | 997 | 3 |
| \(\mathit{RunsDistributionTest}\) | 987 | 13 |
| \(\mathit{LongestRunOfOnesInABlockTest}\ (m = 10000, \text{1-run})\) | 994 | 6 |
| \(\mathit{LongestRunOfOnesInABlockTest}\ (m = 10000, \text{0-run})\) | 991 | 9 |
| \(\mathit{BinaryDerivativeTest}\ (k = 3)\) | 984 | 16 |
| \(\mathit{BinaryDerivativeTest}\ (k = 7)\) | 991 | 9 |
| \(\mathit{AutocorrelationTest}\ (d = 1)\) | 997 | 3 |
| \(\mathit{AutocorrelationTest}\ (d = 2)\) | 991 | 9 |
| \(\mathit{AutocorrelationTest}\ (d = 8)\) | 989 | 11 |
| \(\mathit{AutocorrelationTest}\ (d = 16)\) | 992 | 8 |
| \(\mathit{MatrixRankTest}\) | 993 | 7 |
| \(\mathit{CumulativeTest}\) (Forward) | 988 | 12 |
| \(\mathit{CumulativeTest}\) (Backward) | 988 | 12 |
| \(\mathit{ApproximateEntropyTest}\ (m = 2)\) | 991 | 9 |
| \(\mathit{ApproximateEntropyTest}\ (m = 5)\) | 992 | 8 |
| \(\mathit{LinearComplexityTest}\ (m = 500)\) | 990 | 10 |
| \(\mathit{LinearComplexityTest}\ (m = 1000)\) | 983 | 17 |
| \(\mathit{MaurerUniversalTest}\ (L = 7, Q = 1280)\) | 987 | 13 |
| \(\mathit{DiscreteFourierTransformTest}\) | 990 | 10 |
