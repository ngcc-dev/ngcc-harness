<!-- PDF page 1 -->

# The Hash Function CHIME

April 2026

<!-- PDF page 2 -->

## Contents

1 Description of CHIME 3 \
1.1 Conventions 3 \
1.2 Notation 3 \
1.3 Basic Operations 3 \
1.4 State and State Array Conversion 3 \
1.5 The CHIME Hash Function 4 \
1.5.1 CHIME-512 Description 4 \
1.5.2 CHIME-1024 Description 5 \
1.6 Round Function 5 \
1.6.1 Linear Operation \(\lambda\) 5 \
1.6.2 AddRoundConstant (\(AC\)) 6 \
1.6.3 Non-linear Operation \(\chi\) 6 \
1.6.4 Linear Operation \(\tau\) 7

2 Performance 8 \
2.1 Software Performance 8 \
2.2 Hardware Performance 8

3 Choice of Parameters for CHIME 9 \
3.1 Choice of the Shift and rotation offsets in Round Function 9 \
3.2 Choice of the Round Constants 9 \
3.3 Choice of the Number of Rounds 9

4 Security Claims 10

5 Security Analysis 11 \
5.1 Differential Distribution Table 11 \
5.2 Collision Attacks 11 \
5.2.1 Collision Attacks on CHIME-512 11 \
5.2.2 Collision Attacks on CHIME-1024 11 \
5.3 Preimage Attacks 12 \
5.3.1 State Bit Encoding 12 \
5.3.2 Complexity Calculation for Preimage Attacks 12 \
5.3.3 Preimage Attack Results 13 \
5.4 Second-Preimage Attack 16 \
5.5 Quantum Attack 16 \
5.6 Resistance to Length Extension Attacks 16 \
5.7 Linear Analysis 16 \
5.8 Randomness Testing of CHIME 17

6 Feature Claims 18

A Appendix: Randomness Tests of CHIME 20 \
A.0.1 Random Message Mode Testing 21 \
A.0.2 Output Feedback Mode Testing 21 \
A.0.3 Low Density Mode Testing 22 \
A.0.4 High Density Mode Testing 23

<!-- PDF page 3 -->

## 1 Description of CHIME

### 1.1 Conventions

- **Bit string**: A binary sequence consisting of 0s and 1s.
- **Big-endian**: A data representation format in memory where the most significant byte is on the left (lowest address) and the least significant byte is on the right (highest address).
- **Message**: A bit string of arbitrary length. In this document, the message serves as the input data for the hash function.
- **Hash value**: Length of bit string output after the hash function is applied to the message.
- **State**: The bit string updated during the execution of the hash function.
- **State array**: An array representing the state. The hash function CHIME utilizes a 1536-bit state, divided into six 256-bit state arrays.

### 1.2 Notation

- \(M\): Message.
- \(\lvert M \rvert\): The length in bits of a message M.
- \(M'\): Padded message.
- \(H\): Hash value.
- \(S\): State. It contains six 256-bit state arrays \(A_0, A_1, B_0, B_1, C_0, C_1\).
- \(P\): Permutation.
- \(RC[i]\): The round constant for the \(i\)-th round, containing four identical 64-bit words \(X_i\).

### 1.3 Basic Operations

- \(X \parallel Y\): Concatenation of bit strings \(X\) and \(Y\).
- \(X[i]\): The \(i\)-th bit of bit string \(X\), indexed starting from 0.
- \(X \oplus Y\): Bitwise XOR of bit strings \(X\) and \(Y\) of the same length.
- \(X \ll n\): left-shift by \(n\) bits, operating independently on each 64-bit word.
- \(X \lll n\): left-rotation (circular shift) by \(n\) bits, operating independently on each 64-bit word.
- \(\mathit{Truncate}_{[i]}(S)\): Truncation to the first \(i\) bits of bit string \(S\).
- \(\mathit{Truncate}'_{[i]}(S)\): Truncation to the last \(i\) bits of bit string \(S\).

### 1.4 State and State Array Conversion

The state \(S\) of CHIME is a 1536-bit string, with bits indexed from 0 to 1535. \(S\) is represented as:

\[
S = S[0] \parallel S[1] \parallel \cdots \parallel S[1534] \parallel S[1535].
\]

The 1536-bit state \(S\) can be represented as six 256-bit state arrays, denoted as \(A_0, A_1, B_0, B_1, C_0, C_1\), where:

\[
\begin{aligned}
A_0 &= S[0] \parallel S[1] \parallel \cdots \parallel S[255] \\
A_1 &= S[256] \parallel S[257] \parallel \cdots \parallel S[511] \\
B_0 &= S[512] \parallel S[513] \parallel \cdots \parallel S[767] \\
B_1 &= S[768] \parallel S[769] \parallel \cdots \parallel S[1023] \\
C_0 &= S[1024] \parallel S[1025] \parallel \cdots \parallel S[1279] \\
C_1 &= S[1280] \parallel S[1281] \parallel \cdots \parallel S[1535]
\end{aligned}
\]

The arrangement of \(A_0, A_1, B_0, B_1, C_0, C_1\) is shown in Figure 1.

<!-- PDF page 4 -->

**Figure 1:** Arrangement of State Arrays

> **[Figure description]** A table of three rows and two columns showing the arrangement of the state arrays: first row A0, A1; second row B0, B1; third row C0, C1.

### 1.5 The CHIME Hash Function

CHIME first pads the input message \(M\) to obtain \(M'\), then divides \(M'\) into blocks, absorbs them, and outputs the hash value. The hash value lengths are 512 bits and 1024 bits, respectively. The CHIME hash function is denoted as CHIME-512 and CHIME-1024 based on the hash length. The state size of the permutation \(P\) is 1536 bits. The maximum message length supported by CHIME is at least \(2^{64} - 1\) bits.

#### 1.5.1 CHIME-512 Description

CHIME-512 adopts the Sponge construction [2], as shown in Figure 2. The state \(S\) is 1536 bits, the message block length \(r\) is 512 bits, the capacity \(c\) is 1024 bits, and the hash value length is 512 bits. The permutation \(P\) of CHIME-512 consists of 15 rounds of the round function \(RP\).

**Figure 2:** Sponge Construction [2]

> **[Figure description]** Sponge construction diagram with two horizontal lines (upper rate line, lower capacity line) passing through a chain of four permutation boxes labelled P (the chain is broken by "\(\cdots\)" between the second and third box). The inputs at the left are labelled \(0^r\) (upper line, slash-marked with label \(r\)) and \(0^c\) (lower line, slash-marked with label \(c\)). Above the boxes, the message blocks \(M_0'\), \(M_1'\), \(M_{m-2}'\), \(M_{m-1}'\) each enter by a downward arrow into an XOR node (\(\oplus\)) on the upper line immediately before the first, second, third and fourth P respectively. Between consecutive boxes the upper line is labelled \(r\) and the lower line \(c\); the lower line passes through each P with no XOR. After the last P, a vertical dashed line separates the absorbing phase from the squeezing phase; the upper line continues past the dashed line as an arrow (slash-marked, label \(n\)) ending in the output label \(H\), and the lower line continues as a line (slash-marked, label \(b\text{-}n\)) ending in a vertical terminator bar (discarded).

**Padding** Pad the message \(M\) so that its total length is divisible by \(r = 512\). First, append 1 bit "1" to the end of the message, followed by \(k\) bits "0", and finally append 1 bit "1" to obtain the padded message \(M'\). \(k\) is the smallest non-negative integer satisfying \((\lvert M \rvert + 2 + k) \equiv 0 \pmod{512}\). After padding, \(M'\) is split into \(m\) message blocks of length \(r = 512\) bits: \(M_0', M_1', \ldots, M_{m-1}'\).

**Initialization** Initialize a 1536-bit internal state \(S_0\) by setting all of its bits to 0.

**Absorbing** For each 512-bit message block \(M_i'\) (\(i = 0, \ldots, m-1\)), XOR it with the first 512 bits of the current state, and then execute permutation \(P\) on the entire 1536-bit state:

\[
S_{i+1} = P(S_i \oplus (M_i' \parallel 0^c)).
\]

The absorbing phase ends after all \(m\) message blocks have been processed.

**Squeezing** The state after the absorbing phase is denoted as \(S_{final}\). Truncate the first 512 bits of \(S_{final}\) as the final hash value \(H\), i.e.:

\[
H = \mathit{Truncate}_{512}(S_{final}).
\]

<!-- PDF page 5 -->

#### 1.5.2 CHIME-1024 Description

CHIME-1024 adopts the Sponge-with-feeding-forward construction [5], as shown in Figure 3. The state \(S\) is 1536 bits, the message block length \(r\) is 448 bits, the capacity \(c\) is 1088 bits, and the hash value is 1024 bits. The permutation \(P\) consists of 20 rounds of the round function \(RP\).

**Figure 3:** Sponge-with-feeding-forward Construction [5]

> **[Figure description]** Sponge-with-feeding-forward construction with four permutation boxes, each a tall rounded grey rectangle labelled P, drawn left to right: P1, P2, then "\(\cdots\)", then P3 and P4 (the message blocks above them are \(M_{m-2}'\) and \(M_{m-1}'\)). There are two horizontal wires, an upper (rate) wire and a lower (capacity) wire, each entering the left side of every box. Every wire segment carries a small slash mark (bus width) with a width label below it.
>
> 1. Inputs at the far left: upper wire labelled \(0^r\) (width label \(r\)); lower wire labelled \(IV\) (width label \(c \geq n\)).
> 2. Message injection: above the boxes the labels \(M_0'\), \(M_1'\), \(M_{m-2}'\), \(M_{m-1}'\) each have a downward arrow into an XOR node (\(\oplus\)) on the upper wire, placed immediately before P1, P2, P3 and P4 respectively (so the block is XORed into the upper wire before each P).
> 3. Upper wire: \(0^r\) -> XOR with \(M_0'\) -> P1 -> (wire labelled \(r\)) -> XOR with \(M_1'\) -> P2 -> arrow ending at the "\(\cdots\)". After the dots, (wire labelled \(r\)) -> XOR with \(M_{m-2}'\) -> P3 -> (wire labelled \(r\)) -> XOR with \(M_{m-1}'\) -> P4 -> continues to the right to the dashed line. There is no feed-forward on the upper wire.
> 4. Lower wire: \(IV\) (width \(c \geq n\)) -> P1 (the lower wire enters the box directly, with no XOR before it) -> XOR node (\(\oplus\)) immediately after P1 -> (wire labelled \(c\)) -> P2 -> XOR node after P2 -> arrow ending at the "\(\cdots\)". After the dots, (wire labelled \(c\)) -> P3 -> XOR node after P3 -> (wire labelled \(c\)) -> an extra XOR node (\(\oplus\)) with an upward arrow from the label \(0^{c-1}\Vert 1\) below it -> P4 -> XOR node after P4 -> continues to the dashed line.
> 5. Feed-forward (lower wire): for each of P1, P2, P3 and P4, a line taps the lower wire just before the box (for P4, after the \(0^{c-1}\Vert 1\) XOR node), goes down, runs horizontally along the bottom underneath the box, and goes up into the XOR node on the lower wire immediately after that same box. So the capacity input of each P is XORed into the capacity output of that P.
> 6. Right end: a vertical dashed line after P4 separates absorbing (left) from squeezing (right). Upper wire past the dashed line: slash-marked, width label \(b\text{-}n\), ending in a vertical terminator bar (discarded). Lower wire past the dashed line: slash-marked, width label \(n\), ending in an arrow to the output label \(H\).

**Padding** Pad the message \(M\) so that its total length is divisible by 448. First, append 1 bit "1" to the end of the message, followed by \(k\) bits "0", and finally append 1 bit "1" to obtain the padded message \(M'\). \(k\) is the smallest non-negative integer satisfying \((\lvert M \rvert + 2 + k) \equiv 0 \pmod{448}\). After padding, \(M'\) is split into \(m\) message blocks of length 448 bits: \(M_0', M_1', \ldots, M_{m-1}'\).

**Initialization** Initialize a 1536-bit internal state \(S_0\) by setting all of its bits to 0.

**Absorbing and Feeding-Forward** For each 448-bit message block \(M_i'\) (\(i = 0, \ldots, m-1\)), XOR it with the first 448 bits of the current state, and then execute the following operation on the entire 1536-bit state:

\[
S_{i+1} = P(S_i \oplus (M_i' \parallel 0^c)) \oplus (0^r \parallel \mathit{Truncate}'_{1088}(S_i)).
\]

After absorbing the \((m-1)\)-th message block, execute \(S_{m-1} \leftarrow S_{m-1} \oplus (0^{c-1} \parallel 1)\). The absorbing and feeding-forward phase ends after all \(m\) message blocks have been processed.

**Squeezing** The state after the absorbing phase is denoted as \(S_{final}\). Truncate the last 1024 bits of \(S_{final}\) as the final hash value \(H\), i.e.:

\[
H = \mathit{Truncate}'_{1024}(S_{final}).
\]

### 1.6 Round Function

The round function is denoted as \(RP\), and each round can be represented as:

\[
RP = \tau \cdot \chi \cdot AC \cdot \lambda.
\]

The specific operations are as follows.

#### 1.6.1 Linear Operation \(\lambda\)

Input: State arrays \(A_0, A_1, B_0, B_1, C_0, C_1\) \
Output: State arrays \(A_0, A_1, B_0, B_1, C_0, C_1\)

<!-- PDF page 6 -->

\[
\begin{aligned}
B_1 &\leftarrow B_1 \oplus \Pi_{perm32}(C_1) \\
B_0 &\leftarrow B_0 \oplus A_1 \\
C_0 &\leftarrow C_0 \oplus (A_0 \lll 29) \\
B_1 &\leftarrow B_1 \oplus (A_1 \lll 31) \\
C_1 &\leftarrow C_1 \oplus (A_0 \lll 13) \\
C_0 &\leftarrow C_0 \oplus B_1 \\
A_0 &\leftarrow \Pi_{perm64}(A_0) \\
C_1 &\leftarrow C_1 \oplus \Pi_{perm32}(B_1) \\
A_1 &\leftarrow \Pi_{swap128}(A_1) \\
A_0 &\leftarrow A_0 \oplus \Pi_{swap64}(C_0) \\
A_1 &\leftarrow A_1 \oplus \Pi_{perm32}(B_0) \\
B_1 &\leftarrow B_1 \oplus (A_0 \ll 7) \\
C_1 &\leftarrow C_1 \oplus (A_1 \gg 5)
\end{aligned}
\]

- \(\Pi_{perm32}(X)\) :

  \[
  d_1 \parallel a_1 \parallel b_1 \parallel c_1 \parallel d_0 \parallel a_0 \parallel b_0 \parallel c_0 \longleftarrow a_1 \parallel b_1 \parallel c_1 \parallel d_1 \parallel a_0 \parallel b_0 \parallel c_0 \parallel d_0
  \]

  where \(X = a_1 \parallel b_1 \parallel c_1 \parallel d_1 \parallel a_0 \parallel b_0 \parallel c_0 \parallel d_0\), and \(a_i, b_i, c_i, d_i\) (\(i \in \{0, 1\}\)) are 32-bit words.
- \(\Pi_{perm64}(X)\) :

  \[
  b \parallel c \parallel d \parallel a \longleftarrow a \parallel b \parallel c \parallel d
  \]

  where \(X = a \parallel b \parallel c \parallel d\), and \(a, b, c, d\) are 64-bit words.
- \(\Pi_{swap64}(X)\) :

  \[
  b \parallel a \parallel d \parallel c \longleftarrow a \parallel b \parallel c \parallel d
  \]

  where \(X = a \parallel b \parallel c \parallel d\), and \(a, b, c, d\) are 64-bit words.
- \(\Pi_{swap128}(X)\) :

  \[
  b \parallel a \longleftarrow a \parallel b
  \]

  where \(X = a \parallel b\), and \(a, b\) are 128-bit data blocks.

### 1.6.2 AddRoundConstant (\(AC\))

Input: State array \(A_0\), round \(r\), round constant \(RC_i\) (see Table 7). \
Output: State array \(A_0\)

\[
A_0 \leftarrow A_0 \oplus RC_i
\]

### 1.6.3 Non-linear Operation \(\chi\)

Input: State arrays \(A_0, A_1, B_0, B_1, C_0, C_1\), round \(r\) \
Output: State arrays \(A_0', A_1', B_0', B_1', C_0', C_1'\)

The non-linear layer is described by a 3-bit S-box. The S-box can be implemented in a bit-sliced format, using bitwise logical instructions to operate in parallel on 256-bit vector registers.

Let the 3-bit input variable be \(x = x_0 \parallel x_1 \parallel x_2\), where \(x_0\) is the most significant bit and \(x_2\) is the least significant bit. The mapping rules for this 3-bit S-box are shown in Table 1.

**Table 1:** 3-bit S-box of CHIME

| \(x\) | 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| \(\mathcal{S}(x)\) | 0 | 5 | 3 | 2 | 6 | 1 | 4 | 7 |

<!-- PDF page 7 -->

If \(r\) is an even round, independent \(\chi\) operations are executed on the two lanes \((A_0, B_0, C_0)\) and \((A_1, B_1, C_1)\). That is, values on the same bit positions of \((A_0, B_0, C_0)\) or \((A_1, B_1, C_1)\) are treated as \((x_0, x_1, x_2)\), input to the S-box:

\[
\begin{aligned}
A_0' &= A_0 \oplus (\sim B_0 \wedge C_0) \\
B_0' &= B_0 \oplus (\sim C_0 \wedge A_0) \\
C_0' &= C_0 \oplus (\sim A_0 \wedge B_0)
\end{aligned}
\]

\[
\begin{aligned}
A_1' &= A_1 \oplus (\sim B_1 \wedge C_1) \\
B_1' &= B_1 \oplus (\sim C_1 \wedge A_1) \\
C_1' &= C_1 \oplus (\sim A_1 \wedge B_1)
\end{aligned}
\]

If \(r\) is an odd round, \(\chi\) is performed as follows:

\[
\begin{aligned}
A_0' &= A_0 \oplus (\sim B_1 \wedge C_1) \\
B_1' &= B_1 \oplus (\sim C_1 \wedge A_0) \\
C_1' &= C_1 \oplus (\sim A_0 \wedge B_1)
\end{aligned}
\]

\[
\begin{aligned}
A_1' &= A_1 \oplus (\sim B_0 \wedge C_0) \\
B_0' &= B_0 \oplus (\sim C_0 \wedge A_1) \\
C_0' &= C_0 \oplus (\sim A_1 \wedge B_0)
\end{aligned}
\]

### 1.6.4 Linear Operation \(\tau\)

Input: State arrays \(A_0, A_1, B_0, B_1, C_0, C_1\) \
Output: State arrays \(A_0', A_1', B_0', B_1', C_0', C_1'\)

In rounds \(3k, 3k+1, 3k+2\) (where \(k\) is a non-negative even integer), the state arrays are updated as follows:

\[
\begin{aligned}
A_0' &= C_1, & C_1' &= C_0, & C_0' &= B_1 \\
B_1' &= B_0, & B_0' &= A_1, & A_1' &= A_0
\end{aligned}
\]

In rounds \(3k, 3k+1, 3k+2\) (where \(k\) is a positive odd integer), the state arrays are updated as follows:

\[
\begin{aligned}
A_0' &= A_1, & A_1' &= B_0, & B_0' &= B_1 \\
B_1' &= C_0, & C_0' &= C_1, & C_1' &= A_0
\end{aligned}
\]

<!-- PDF page 8 -->

## 2 Performance

This section provides the performances of CHIME-512, CHIME-1024, and SHA2-512.

### 2.1 Software Performance

Table 2 shows the software speed of CHIME and SHA2-512. We implement them in C code. We test the speed on the Intel(R) Core(TM) i7-12700F 2.10GHz processor, 64GB RAM and a 64-bit Windows 11 operating system.

**Table 2:** Software Speed of CHIME and SHA2-512 (Mbps)

| Hash Function | 128B | 1KB | 16KB | 100MB | 1GB |
| --- | --- | --- | --- | --- | --- |
| CHIME-512 | 5379.808 | 7656.591 | 8146.979 | 8106.658 | 8123.119 |
| CHIME-1024 | 3522.831 | 4567.534 | 4711.410 | 4674.571 | 4659.169 |
| SHA2-512 | 411.967 | 1970.631 | 3863.974 | 4111.810 | 4073.325 |
| SHA2-512\_openssl | 3232.341 | 6485.655 | 7494.270 | 7480.632 | 7463.372 |

As seen from Table 2, the software execution speed of CHIME-512 is approximately twice that of the baseline implementation of SHA2-512, and slightly higher than the OpenSSL-based implementation of SHA2-512.

### 2.2 Hardware Performance

The hardware implementation for CHIME-512, CHIME-1024, and SHA2-512 are shown in Table 3 and Table 4. We implement them on the 28nm Artix-7 series xc7a35tcpg236-1 device. All hash functions implement the message padding circuits. The hash functions are written in System Verilog. The simulation, synthesis, and implementation tools used are Vivado 2024.1. Due to the limited IO interfaces of the device, the core modules of the hash functions cannot be implemented directly, so a wrapper layer is added for serial IO. All data in this section corresponds to the core module of the hash functions.

**Table 3:** Throughput of SHA2-512-core, CHIME-512-core, and CHIME-1024-core (Mbps)

| Hash Function | 128B | 1KB | 16KB | 100MB | 1GB |
| --- | --- | --- | --- | --- | --- |
| SHA2-512-core | 230.226 | 549.466 | 674.779 | 685.196 | 685.197 |
| CHIME-512-core | 2981.251 | 4150.887 | 4381.088 | 4397.343 | 4397.345 |
| CHIME-1024-core | 2273.444 | 2903.895 | 3018.846 | 3023.679 | 3023.681 |

**Table 4:** Metrics of SHA2-512-core, CHIME-512-core, and CHIME-1024-core

| Metric | SHA2-512-core | CHIME-512-core | CHIME-1024-core |
| --- | --- | --- | --- |
| Critical Path (ns) | 16.967 | 5.552 | 5.652 |
| Area (slices) | 1552 | 2114 | 2509 |
| Throughput/Area (Mbps/Slice) | 0.441 | 2.080 | 1.205 |
| Power (W) | 0.083 | 1.325 | 1.186 |
| Energy (\(10^{-12}\) J/bit) | 115.521 | 287.395 | 374.066 |

From Table 3 and Table 4, we can get thar the hardware execution speed of CHIME-512-core is 6.41 to 12.9 times that of SHA2-512-core, with a hardware area 1.36 times larger The hardware execution speed of CHIME-1024-core is 4.41 to 9.87 times that of SHA2-512-core, with a hardware area 1.61 times larger.

By adjusting the synthesis and implementation strategies, as well as clock constraints, the tools can be guided to optimize for area or critical path. The hardware implementation parameters of CHIME-512-core and CHIME-1024-core under different strategies are shown in Table 5.

<!-- PDF page 9 -->

**Table 5:** Area, Critical Path, and Throughput of CHIME-512-core and CHIME-1024-core under Different Optimization Strategies

| Hash Function | Strategy | Area (Slices) | Critical Path (ns) | Throughput (Mbps) / 128B | Throughput (Mbps) / 1KB | Throughput (Mbps) / 16KB | Throughput (Mbps) / 100MB | Throughput (Mbps) / 1GB |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| CHIME-512-core | Normal Impl. | 2075 | 15.047 | 1100.01 | 1531.58 | 1616.52 | 1622.52 | 1622.52 |
| CHIME-512-core | Area Opt. 1 | 1757 | 15.386 | 1075.78 | 1497.84 | 1580.90 | 1586.77 | 1586.77 |
| CHIME-512-core | Area Opt. 2 | 1781 | 21.105 | 784.26 | 1091.96 | 1152.51 | 1156.79 | 1156.79 |
| CHIME-512-core | Area Opt. 3 | 1748 | 21.035 | 786.87 | 1095.59 | 1156.35 | 1160.64 | 1160.64 |
| CHIME-512-core | Throughput Opt. | 2128 | 5.395 | 3068.01 | 4271.68 | 4508.58 | 4525.31 | 4525.31 |
| CHIME-1024-core | Normal Impl. | 2425 | 14.388 | 893.07 | 1140.73 | 1185.89 | 1187.78 | 1187.78 |
| CHIME-1024-core | Area Opt. 1 | 2216 | 20.666 | 621.77 | 794.19 | 825.63 | 826.95 | 826.95 |
| CHIME-1024-core | Area Opt. 2 | 2233 | 17.610 | 729.67 | 932.02 | 968.91 | 970.46 | 970.46 |
| CHIME-1024-core | Area Opt. 3 | 2268 | 18.083 | 710.58 | 907.64 | 943.57 | 945.08 | 945.08 |
| CHIME-1024-core | Throughput Opt. | 2877 | 5.647 | 2275.46 | 2906.47 | 3021.52 | 3026.36 | 3026.36 |

## 3 Choice of Parameters for CHIME

### 3.1 Choice of the Shift and rotation offsets in Round Function

The shift and rotation offsets in the round function are selected in terms of the avalanche effect tested over 3-6 rounds permutation. The avalanche effect from 3 rounds to 6 rounds are shown in Table 6. The minimum flip proportion represents the smallest proportion of output bit flips among the tested samples. The average flip proportion represents the average proportion across all tested samples.

**Table 6:** Avalanche Effect Test Results for 3-6 Rounds Permutation

| Metric | 3 Rounds | 4 Rounds | 5 Rounds | 6 Rounds |
| --- | --- | --- | --- | --- |
| Min Flip Proportion (%) | 4.9 | 20.4 | 38.9 | 45.1 |
| Avg Flip Proportion (%) | 21.9 | 42.8 | 49.6 | 50.0 |

### 3.2 Choice of the Round Constants

The round constant \(RC_i\) consists of 4 identical 64-bit words, each denoted as \(X_i\). The 64-bit word \(X_i\) for the \(i\)-th round is generated by the following formula:

\[
X_i = \text{0xDEADBEEF00000000} \oplus i \oplus (\text{0x9E3779B97F4A7C15} \times (i + 1)).
\]

Here, 0x9E3779B97F4A7C15 is an unsigned 64-bit constant derived from the golden ratio. The lower 64 bits of the multiplication result are then used in the XOR operation. The round constants are shown in Table 7.

### 3.3 Choice of the Number of Rounds

The recommended number of rounds for CHIME-512 is 15, and the recommended number of rounds for CHIME-1024 is 20. This selection relies on the round margins established in the security analysis.

<!-- PDF page 10 -->

**Table 7:** Round Constants (Hexadecimal)

| **Round \(i\)** | **Constant \(X_i\)** |
| --- | --- |
| 0 | 0x409AC7567F4A7C15 |
| 1 | 0xE2C34D9DFE94F82B |
| 2 | 0x040BD3C37DDF743D |
| 3 | 0xA670580AFD29F057 |
| 4 | 0xC9B8DE707C746C6D |
| 5 | 0x6BE164B7FBBEE87B |
| 6 | 0x8D29EAFD7B096495 |
| 7 | 0x2F167324FA53E0AF |
| 8 | 0x515EF96A799E5CB5 |
| 9 | 0xF0877FD1F8E8D8DB |

| **Round \(i\)** | **Constant \(X_i\)** |
| --- | --- |
| 10 | 0x12CF8417783354ED |
| 11 | 0xB4340A5EF77DD0F7 |
| 12 | 0xD67C908476C84D1D |
| 13 | 0x79A516CBF612C92B |
| 14 | 0x9BED9F31755D4535 |
| 15 | 0x3DDA2578F4A7C15F |
| 16 | 0x5F02ABBE73F23D75 |
| 17 | 0xC14B31E5F33CB96B |
| 18 | 0x60B3B62B7287359D |
| 19 | 0x82F83C92F1D1B1B7 |

## 4 Security Claims

Let the hash value be \(n\) bits, the rate be \(r\) bits, the capacity be \(c\) bits, the squeezing rate be \(r'\) bits, and the permutation of the hash function be a random permutation. Hash functions adopting the Sponge construction [2] and the Sponge-with-feeding-forward construction [5] possess the following properties.

**Property 1:** A hash function adopting the Sponge construction [2] has the following generic security properties.

- The time complexity for collision attacks is \(\min\{2^{n/2}, 2^{c/2}\}\).
- The time complexity for preimage attacks is \(\min\{2^{\min\{n,b\}}, \max\{2^{\min\{n,b\}-r'}, 2^{c/2}\}\}\).
- The time complexity for second-preimage attacks is \(\min\{2^{n}, 2^{c/2}\}\).

**Property 2:** A hash function adopting the Sponge-with-feeding-forward construction [5] has the following generic security properties.

- The time complexity for collision attacks is \(2^{n/2}\).
- The time complexity for preimage attacks is \(2^{n}\).
- The time complexity for second-preimage attacks is \(\min\{2^{n}, 2^{c-64}\}\).

Based on Properties 1 and 2, the security claims for hash functions CHIME-512 and CHIME-1024 are shown in Table 8.

**Table 8:** Security Claims for Hash Functions

| Hash Function | Collision Attack | Preimage Attack | Second-Preimage Attack |
| --- | --- | --- | --- |
| CHIME-512 | \(2^{256}\) | \(2^{512}\) | \(2^{512}\) |
| CHIME-1024 | \(2^{512}\) | \(2^{1024}\) | \(2^{1024}\) |

<!-- PDF page 11 -->

## 5 Security Analysis

This section provides a security analysis of the hash function CHIME against collision attacks, preimage attacks, and second-preimage attacks under both classical and quantum computing settings, as well as their resistance to length extension attacks.

### 5.1 Differential Distribution Table

Table 9 presents the Differential Distribution Table (DDT) for the S-box of CHIME, where the maximum probability for an input difference transitioning to an output difference is \(2^{-2}\).

**Table 9:** DDT of the CHIME S-box

| | 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 0 | 8 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 1 | 0 | 2 | 0 | 2 | 0 | 2 | 0 | 2 |
| 2 | 0 | 0 | 2 | 2 | 0 | 0 | 2 | 2 |
| 3 | 0 | 2 | 2 | 0 | 0 | 2 | 2 | 0 |
| 4 | 0 | 0 | 0 | 0 | 2 | 2 | 2 | 2 |
| 5 | 0 | 2 | 0 | 2 | 2 | 0 | 2 | 0 |
| 6 | 0 | 0 | 2 | 2 | 2 | 2 | 0 | 0 |
| 7 | 0 | 2 | 2 | 0 | 2 | 0 | 0 | 2 |

### 5.2 Collision Attacks

#### 5.2.1 Collision Attacks on CHIME-512

This paper uses automatic tool based on SAT to get the number of active S-boxes in differential characteristics of CHIME-512. The probability of the input and output differences holding for an active S-box is \(2^{-2}\). It can be concluded that 15-round CHIME-512 can resist collision attacks.

- The input difference is unconstrained and the output difference in the hash value is 0, then the number of active S-boxes are as follows.
  - The number of active S-boxes for 3-round CHIME-512 is \(\le 8\).
  - The number of active S-boxes for 4-round CHIME-512 is \(\le 14\).
  - The number of active S-boxes for 5-round CHIME-512 is \(\le 51\).
  - The number of active S-boxes for 6-round CHIME-512 is \(\le 28\).
  - The number of active S-boxes for 7-round CHIME-512 is \(\le 93\).
  - The number of active S-boxes for 8-round CHIME-512 is \(\le 72\).
  - The number of active S-boxes for 9-round CHIME-512 is \(\le 58\).
  - The number of active S-boxes for 10-round CHIME-512 is \(\ge 128\).

#### 5.2.2 Collision Attacks on CHIME-1024

This paper uses automatic tool based on SAT to get the number of active S-boxes in differential characteristics of CHIME-1024. The probability of the input and output differences holding for an active S-box is \(2^{-2}\). It can be concluded that 20-round CHIME-1024 can resist collision attacks.

- The input difference is unconstrained and the output difference in the hash value is 0, considering the feeding-forward, the numbers of active S-boxes are as follows.
  * The number of active S-boxes for 5-round CHIME-1024 is \(\le 34\).
  * The number of active S-boxes for 6-round CHIME-1024 is \(\le 30\).
  * The number of active S-boxes for 7-round CHIME-1024 is \(\le 36\).
  * The number of active S-boxes for 8-round CHIME-1024 is \(\le 40\).
  * The number of active S-boxes for 9-round CHIME-1024 is \(\le 97\).
  * The number of active S-boxes for 10-round CHIME-1024 is \(\le 50\).
  * The number of active S-boxes for 11-round CHIME-1024 is \(\ge 256\).

<!-- PDF page 12 -->

### 5.3 Preimage Attacks

Based on the Meet-in-the-Middle (MitM) preimage attack in [7, 8], preimage attacks against 3-round CHIME-512 and 3-round CHIME-1024 can be constructed. This paper did not find preimage attacks on 4-round CHIME-512 or 4-round CHIME-1024.

#### 5.3.1 State Bit Encoding

[7, 8] divides the input into two sets of independent variables and one set of constants. The two sets of independent variables are represented by red and blue variables, respectively. The constants are represented by gray variables. On the one hand, as the state bits propagate through the round functions, the output bits will be different state types. On the other hand, some relation can be deduced backwards from the hash value. Thus, matching conditions can be constructed to carry out MitM preimage attacks.

By using the automatic tool based on SAT, each state bit can be encoded using a triplet \((w_0, w_1, w_2)\). The meanings of the various state bit types are detailed in Table 10. Furthermore, in the cancellation state, \(c_{\mathrm{lin}}\) and \(c_{\mathrm{non}}\) are introduced to represent linear cancellations and non-linear cancellations, respectively.

**Table 10:** State Bit Encoding

| Encoding \((w_0, w_1, w_2)\) | CHIME | Description |
| --- | --- | --- |
| \((0, 1, 0)\) | gray | Gray represents constant bits |
| \((0, 1, 1)\) | red | Red bits |
| \((1, 1, 0)\) | blue | Blue bits |
| \((0, 0, 0)\) | white | White represents non-linear parts where red and blue variables are multiplied |
| \((0, 0, 1)\) | pink | Pink represents non-linear parts with red variables multiplication but no blue variable involvement |
| \((1, 1, 1)\) | green | Green represents linear combination of red and blue variables |
| \((1, 0, 1)\) | maroon | Maroon represents non-linear part of red variables multiplication in addition with linear part of blue variables |

#### 5.3.2 Complexity Calculation for Preimage Attacks

According to the conclusions in [8], the time complexity and memory complexity for the preimage attack on CHIME-512 are calculated as follows:

\[
\begin{aligned}
T_{512} &= \max\left\{2^{512-\sigma+n_c},\ 2^{h-\min(n_{\mathrm{blue}},\, n_{\mathrm{red}},\, n_{\mathrm{matching}})}\right\}, \\
M_{512} &= \max\left\{2^{\,n_{\mathrm{red}}-n_{\mathrm{lin}}},\ 2^{\,n_{\mathrm{blue}}}\right\}.
\end{aligned}
\]

The time complexity and memory complexity for the preimage attack on CHIME-1024 are calculated as follows:

\[
\begin{aligned}
T_{1024} &= \max\left\{2^{1024-\min(n_{\mathrm{blue}},\, n_{\mathrm{red}}-\sigma,\, n_{\mathrm{matching}})},\ 2^{\sigma+n_c+576}\right\}, \\
M_{1024} &= \max\left\{2^{\,n_{\mathrm{red}}-n_{\mathrm{lin}}},\ 2^{\,n_{\mathrm{blue}}}\right\}.
\end{aligned}
\]

Here \(\sigma = n_{\mathrm{lin}} + n_{\mathrm{non}}\) denotes the total number of cancellations, \(n_c\) denotes the number of bit conditions that the capacity part of the initial state must satisfy, \(n_{\mathrm{matching}}\) denotes the number of matching points. \(n_{\mathrm{red}}\) and \(n_{\mathrm{blue}}\) represent the number of red bits and blue bits, respectively.

For CHIME-512, using the end-matching scheme (see Figure 4), we introduce red and blue variables from the initial state and propagate them forward to the \(\chi\) operation of the 2nd or 3rd round (rounds are indexed starting from 0), matching with the hash value, as illustrated in Figure 4.

<!-- PDF page 13 -->

Due to the characteristics of the round function, when the red and blue variables propagate to the 2nd round, a portion of the output capacity must be guessed to potentially achieve a MitM match. Additionally, because the round function of CHIME differs from SHA-3, the linearization of round 0 in CHIME cannot directly adopt the linearization method of SHA-3 [7, 8]. This paper employs automatic tool based on SAT to search the linearization path with the maximum degrees of freedom. Therefore, \(n_c\) varies across different linearization paths.

For CHIME-1024 with a feeding-forward mechanism, this paper utilizes the end-matching scheme (see Figure 5(a)) and feeding-forward mid-matching scheme (see Figure 5(b)) to give preimage attacks on round-reduced CHIME-1024. The latter (see Figure 5(b)) introduces red and blue variables from the output of round 0, propagates them backward to the initial state to obtain conditions on the capacity, i.e., \(n_c\) non-constant bits appearing in the capacity. It then propagates through the feeding-forward state to the end of round 3, and continues backward for one round. Then it matches the bit relations from the forward propagation at the output of \(\chi\) in round 2.

**Figure 4:** 3-Round End-Matching and 4-Round End-Matching for CHIME-512

> **[Figure description]** Two diagrams, (a) and (b), each made of three tall unfilled rectangles in a row (left, middle, right). Left rectangle (both panels): split by a horizontal line into an upper part labeled "red and blue" and a larger lower part labeled "condition in capacity" (three lines: "condition", "in", "capacity"). Middle rectangle (both panels): unlabeled. Right rectangle (both panels): split by a horizontal line into a small upper part labeled "hash" and a larger lower part. Connections common to both panels:
>
> 1. A red curved arrow, from the right edge of the "red and blue" part of the left rectangle, arching above the middle rectangle to the "hash" part of the right rectangle (arrowhead at the left edge of the "hash" part).
> 2. A blue curved arrow, from the same point, curving below (through the middle rectangle) to the left edge of the "hash" part of the right rectangle.
> 3. A black arrow labeled "Linearization" from the right edge of the "condition in capacity" part of the left rectangle to the left edge of the middle rectangle.
>
> (a) A black arrow labeled "two rounds" from the right edge of the middle rectangle to the left edge of the lower part of the right rectangle. The lower part of the right rectangle is labeled "guess" and has a dotted horizontal line across it below the label (the part below the dotted line is unlabeled).
>
> (b) A black arrow labeled "three rounds" from the right edge of the middle rectangle to the left edge of the lower part of the right rectangle. The lower part of the right rectangle has no label and no dotted line.
>
> Panel captions: (a), (b).

**Figure 5:** 3-Round End-Matching and 4-Round Mid-Matching for CHIME-1024

> **[Figure description]** Two diagrams, (a) and (b).
>
> (a) Three tall unfilled rectangles in a row. Left rectangle: upper part "red and blue", lower part "condition in capacity" (three lines). Middle rectangle: unlabeled. Right rectangle: split by a horizontal line into an unlabeled upper part and a lower part labeled "hash". Connections: (1) a black arrow labeled "Linearization" from the right edge of the lower part of the left rectangle to the left edge of the middle rectangle; (2) a black arrow labeled "two rounds" from the right edge of the middle rectangle to the left edge of the right rectangle (at the split line); (3) a red curved arrow from the right edge of the "red and blue" part, arching above the middle rectangle, to the left edge of the "hash" part of the right rectangle; (4) a blue curved arrow from the same point, passing through the middle rectangle, to the left edge of the "hash" part; (5) a black line from the bottom centre of the left rectangle down, then horizontally right below the middle rectangle, then up with an arrowhead into the bottom of the right rectangle (unlabeled).
>
> (b) Four tall unfilled rectangles in a row. Rectangle 1 (left): split into an unlabeled upper part and a lower part labeled "condition in capacity" (three lines). Rectangle 2: labeled "red and blue". Rectangle 3: labeled "matching". Rectangle 4 (right): split into an unlabeled upper part and a lower part labeled "hash". Connections:
>
> 1. Between rectangles 1 and 2: a black double-headed arrow labeled "Backward 1 round"; a red curved arrow and a blue curved arrow from rectangle 2, arching above and below the label, with arrowheads at rectangle 1.
> 2. Between rectangles 2 and 3: a black arrow labeled "Forward 2 rounds" pointing from rectangle 2 to rectangle 3; a red curved arrow and a blue curved arrow from rectangle 2 with arrowheads at rectangle 3.
> 3. Between rectangles 3 and 4: a black double-headed arrow labeled "Backward r round"; a red curved arrow and a blue curved arrow from rectangle 4 with arrowheads at rectangle 3.
> 4. Feedback: a black line from the bottom of rectangle 1 down, horizontally right below rectangles 2 and 3, then up with an arrowhead into the bottom of rectangle 4, labeled "Feedback"; a red and a blue curved arrow run along it from the bottom of rectangle 1 to the bottom of rectangle 4 (arrowheads at rectangle 4).
>
> Panel captions: (a), (b).

#### 5.3.3 Preimage Attack Results

The preimage analysis results for CHIME-512 and CHIME-1024 are shown in Table 11 and Table 12, respectively, where \(T\) represents time complexity and \(M\) represents memory complexity. The 3-round MitM paths for CHIME-512 and CHIME-1024 are shown in Figure 6 and Figure 7, respectively. Compared with SHA-3, it is more difficult to linearize CHIME. And the remaining degrees of freedom in the system after linearization are fewer than that of SHA-3.

3-round CHIME-512 and CHIME-1024 exhibit high resistance to MitM preimage attacks. This paper did not find preimage attacks for 4-round CHIME-512 or CHIME-1024.

<!-- PDF page 14 -->

**Figure 6:** MitM End-Matching Path of 3-Round CHIME-512

> **[Figure description]** Two bit-state maps ("state=0" on the left, "state=30" on the right) joined by an arrow labeled "hash-512 3r" pointing from the left map to the right map. Both maps have the vertical axis label "bit rows in each register", with four lanes (tick labels "lane 0", "lane 1", "lane 2", "lane 3", separated by horizontal black lines, lane 0 at the top) and six register columns on the horizontal axis labeled A0, A1, B0, B1, C0, C1 (columns separated by white gaps). Each lane of each column has 64 bit rows (lane height divided into 64 equal rows; bit index 0 is the topmost row of the lane, 63 the bottom). In the left map red and blue bars occur in columns A0 and A1 only; columns B0, B1, C0, C1 are entirely gray.
>
> Colour code in the tables: R = red, B = blue, G = green, M = maroon (dark red), P = pink, X = gray. A bit index with a letter (e.g. R4) is one bit row of that colour; "G29-31" is the run of bit rows 29 to 31. All bit rows of a lane that are not listed have the column background colour (gray in the left map, white in the right map). Entries were read from the rendered figure by pixel sampling.
>
> Left map, "state=0" (background of every register column is gray = constant bits):
>
> | Register | Lane 0 | Lane 1 | Lane 2 | Lane 3 |
> | --- | --- | --- | --- | --- |
> | A0 | R4 R10 B13 R16 R19 R22 B25 B28 B31 R34 R39 B45 R48 R51 B54 B57 B60 R63 | R0 R3 B6 B12 B23 B26 B29 B32 R35 R38 R41 R47 R53 R59 | R19 B25 R31 B48 B54 B60 | R0 R3 R6 R12 R18 R24 R30 B35 B38 B41 R47 B52 B55 B58 B61 |
> | A1 | B33 B62 | R37 B40 B43 R49 | R33 B62 | none |
> | B0 | none | none | none | none |
> | B1 | none | none | none | none |
> | C0 | none | none | none | none |
> | C1 | none | none | none | none |
>
> Right map, "state=30" (background of every register column is white):
>
> | Register | Lane 0 | Lane 1 | Lane 2 | Lane 3 |
> | --- | --- | --- | --- | --- |
> | A0 | G1 G8 G14 M20 M23 G29 M43 M55 | G1-2 G29-30 G33 G59 G61 | M8 G14 G20 G27 G29-30 G43 G45 G49 G52 G58 | G0-2 G4 G14 G20 M21 G26-27 G30-33 G36 P37 G42 G48-49 M54 M56 G58-59 G62 |
> | A1 | G0 M4 G12 G20 G23 G26 R33 G36 M42 G45 M51 M54 G62 | G0 M4 G7 G20 G30 G32 G47 G49 G53 G58-60 B61 | G0 G3 G12 G14 G17 G26 B28-29 G32-33 M36 G44 G52 G60 | G4 M7 M10 G13 M19 G30 G32 M36 G45 G47 M51 R52 G53 G58 G62-63 |
> | B0 | G0 G14-15 G17 G21 G23 G26-28 B29 G32 G36 G44 G52 G55 G58 R59 G60 | X1 G4 G7 M10 G13 M19 M22 G30 G32 G36 G39 G47 R52 B53 B58 G59 G62 | G0 M2 G3 P4 G9 G12-13 R15 G16 G19 R20-21 G23-26 G29-32 G35 R36 X37 B42 G43-46 X48 B49 G50-52 R54 G57 B58 B60-62 G63 | G0-1 P3-4 G5 G7 B8 G10-13 X14 G16-17 G20 G22 G28 B30 G31-32 G34 G36 M39 G41-42 M44 G45 G47 G49-53 G56-57 B58 G59-60 B61 G62-63 |
> | B1 | G1 M13 G59-62 | M23 M52 G63 | M1 G13 G20 G23 G36 G42 G45 G57-59 G62 | M14 G20 G26 G29 M30 M47 M49 G52 G55 B58 G61 |
> | C0 | G1-2 G29-30 G33 G59 G61 | G1 G8 G14 M20 M23 G29 M43 M55 | G0-2 G4 G14 M16 G20-21 G26-27 G30-33 G36 P37 G42 G48-49 M54 M56 G58-59 G62 | G0 G3 M8 G14 G20-21 G26-27 G29-30 M40 G43 G45 G49 G52 G58 G61 |
> | C1 | none | none | G17 G22 M37 | M4 G37 G52 G58 G63 |

<!-- PDF page 15 -->

**Figure 7:** MitM End-Matching Path of 3-Round CHIME-1024

> **[Figure description]** Two bit-state maps ("state=0" on the left, "state=30" on the right) joined by an arrow labeled "hash-1024 3r" pointing from the left map to the right map. Both maps have the vertical axis label "bit rows in each register", with four lanes (tick labels "lane 0", "lane 1", "lane 2", "lane 3", separated by horizontal black lines, lane 0 at the top) and six register columns on the horizontal axis labeled A0, A1, B0, B1, C0, C1 (columns separated by white gaps). Each lane of each column has 64 bit rows (lane height divided into 64 equal rows; bit index 0 is the topmost row of the lane, 63 the bottom). In the left map red and blue bars occur in column A0 only, in lanes 1 and 3; all other columns and lanes are entirely gray.
>
> Colour code in the tables: R = red, B = blue, G = green, M = maroon (dark red), P = pink, X = gray. A bit index with a letter (e.g. R4) is one bit row of that colour; "G29-31" is the run of bit rows 29 to 31. All bit rows of a lane that are not listed have the column background colour (gray in the left map, white in the right map). Entries were read from the rendered figure by pixel sampling.
>
> Left map, "state=0" (background of every register column is gray = constant bits):
>
> | Register | Lane 0 | Lane 1 | Lane 2 | Lane 3 |
> | --- | --- | --- | --- | --- |
> | A0 | none | R0 R2 R4 R6 B8 R10 B12 R14 R16 R18 B20 R22 B24 B26 B28 B30 B32 B34 R36 R40 R42 R46 R48 B52 R54 R58 B60 | none | R1 R5 B7 B11 B13 B17 B19 R23 B25 R29 R31 B35 B37 B39 R41 R43 R45 R47 B49 R51 B53 R55 B57 B59 B61 B63 |
> | A1 | none | none | none | none |
> | B0 | none | none | none | none |
> | B1 | none | none | none | none |
> | C0 | none | none | none | none |
> | C1 | none | none | none | none |
>
> Right map, "state=30" (background of every register column is white):
>
> | Register | Lane 0 | Lane 1 | Lane 2 | Lane 3 |
> | --- | --- | --- | --- | --- |
> | A0 | G2 G29-31 G53 G59-60 | none | G0 G2 G7 M8 G31 G52 G57 | M62 |
> | A1 | G4 G8 G18 G24 G30 G36 G38 M39 G41 M45 G47 G53 G59 | G1 G15 G21 M25-26 G29 G31 G33 M39 M41 G45 | G7 M9 G13 M21 G36 G38 G53 G56 M58 | G6 M7 M9 G12 M13 G14 G18 G22 G24 G26-27 G30 M34 G40 G57 G61-63 |
> | B0 | G1 G7 P9 G13 M21 G32 G36 G38 G40 G42 G44 G46 G48 G50 G52-54 G56 G58-59 B60 G62 | G0 B2 G4 G6 P7 G8-10 G12 P13 R14 G15-16 G18 R20 G21-22 G24 G26-27 G30 G33-34 G40 G46 B47 G52 R53 G57-58 B59 G60-63 | M2 G4 G8 G18 G24-25 G29-31 G35-39 G41 G43 G45 G47 G49 R51 G53 G55 G57 G59 G61 G63 | G1 G3-5 B6 G7 G9 G11 G13 G15 G17 G19 G21 G23 B24 M25 P26 G29 B31 G33 G35 G38 M39 M41 G44-46 G50 G54 B56-57 G58-59 B60 G61 B62 G63 |
> | B1 | G23 | G59-60 | G0 G24 G58 G62-63 | G57 M59 G62 |
> | C0 | M19 | G2 G29-31 G33 G41 G47 G53 G59-60 | G20 M26 M62 | G0 G2 G7 M8 G28 G30-31 M36 G38 G44 G50 G52 G56-57 |
> | C1 | G35 G41 G58 | G0-1 | G58 G61 M63 | M4 M18 G62 |

<!-- PDF page 16 -->

**Table 11:** Preimage Attack Results on CHIME-512

| Rounds | \(n_{\mathrm{red}}\) | \(n_{\mathrm{blue}}\) | \(n_c\) | \(n_{\mathrm{lin}}\) | \(n_{\mathrm{non}}\) | \(\sigma\) | \(n_{\mathrm{matching}}\) | \(T\) | \(M\) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 3 Rounds | 31 | 30 | 480 | 1 | 0 | 1 | 30 | \(2^{482}\) | \(2^{30}\) |
| 4 Rounds | 49 | 8 | 450 | 81 | 0 | 81 | 0 | \(2^{544}\) | \(2^{8}\) |

**Table 12:** Preimage Attack Results on CHIME-1024

| Scheme | \(n_{\mathrm{red}}\) | \(n_{\mathrm{blue}}\) | \(n_c\) | \(n_{\mathrm{lin}}\) | \(n_{\mathrm{non}}\) | \(\sigma_{\mathrm{small}}\) | \(n_{\mathrm{matching}}\) | \(T\) | \(M\) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| End-Matching 3R | 27 | 26 | 415 | 1 | 0 | 1 | 182 | \(2^{998}\) | \(2^{26}\) |
| End-Matching 4R | 52 | 1 | 415 | 20 | 0 | 20 | 0 | \(2^{1024}\) | \(2^{32}\) |
| Feedback Mid-Matching 4R | 390 | 58 | 1037 | 56 | 0 | 56 | 0 | \(2^{1669}\) | \(2^{372}\) |

### 5.4 Second-Preimage Attack

The results of second-preimage attacks for CHIME-512 and CHIME-1024 are consistent with that of the preimage attacks. The 15-round CHIME-512 and 20-round CHIME-1024 can resist second-preimage attacks.

### 5.5 Quantum Attack

The complexity for Grover's algorithm [4] to find a hash function collision is \(T = O(2^{n/2}), S = O(1)\) or \(T = O(2^{n/3}), S = O(2^{n/3})\). Here the time complexity \(T\) corresponds to the depth of the quantum circuit under the quantum circuit model, and the space complexity \(S\) corresponds to the scale of the quantum circuit. Currently, there is no generic quantum collision attack satisfying \(T \times S < 2^{n/2}\). If a collision attack satisfying \(T \times S < 2^{n/2}\) can be found for a specific hash function, it is considered an effective quantum collision attack under the quantum time-space tradeoff.

The Sponge construction [2] and the Sponge-with-feeding-forward construction [5] possess no exploitable structural weaknesses [3]. Thus, the bound against quantum attacks is the generic bound [4].

### 5.6 Resistance to Length Extension Attacks

Length extension attacks occur when an attacker, ignorant of an input \(M\) but knowing its hash value \(H(M)\), attempts to calculate the value of \(H(M \parallel X)\) for some string \(X\). For a hash function based on the Sponge construction, a length extension attack is successful only if one can recover the internal state at the end of the squeezing phase of \(M\), which fundamentally reduces to a state recovery problem [2]. If a hash function is secure against state recovery attacks, then it can resist length extension attacks.

For the Sponge-with-feeding-forward construction [5], it XORs a constant \(0^{c-1} \parallel 1\) into the capacity part before absorbing the final message block. Therefore, it can resist length extension attack.

In conclusion, both CHIME-512 and CHIME-1024 can resist length extension attacks.

### 5.7 Linear Analysis

Table 13 presents the Linear Approximation Table (LAT) for the S-box, where the maximum linear bias is \(2^{-2}\). Based on automated modeling analysis, the linear analysis results for permutation \(P\) are as follows.

- For a 4-round permutation, the minimum number of active S-boxes in linear analysis is \(\le 15\) and \(> 10\).
- For a 5-round permutation, the minimum number of active S-boxes in linear analysis is \(\le 31\).

<!-- PDF page 17 -->

**Table 13:** Linear Approximation Table (LAT) of CHIME

|  | 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 0 | 8 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 1 | 0 | 4 | 0 | 4 | 0 | -4 | 0 | 4 |
| 2 | 0 | 0 | 4 | -4 | 0 | 0 | 4 | 4 |
| 3 | 0 | 4 | -4 | 0 | 0 | 4 | 4 | 0 |
| 4 | 0 | 0 | 0 | 0 | 4 | 4 | -4 | 4 |
| 5 | 0 | -4 | 0 | 4 | 4 | 0 | 4 | 0 |
| 6 | 0 | 0 | 4 | 4 | -4 | 4 | 0 | 0 |
| 7 | 0 | 4 | 4 | 0 | 4 | 0 | 0 | -4 |

- For a 6-round permutation, the minimum number of active S-boxes in linear analysis is \(\le 45\).
- For a 7-round permutation, the minimum number of active S-boxes in linear analysis is \(\le 63\).
- For a 8-round permutation, the minimum number of active S-boxes in linear analysis is \(\le 126\).

### 5.8 Randomness Testing of CHIME

To evaluate the statistical properties of the hash function CHIME, the comprehensive test suite specified in NIST Special Publication 800-22 Revision 1a was utilized [6]. The randomness testing results for CHIME are provided in Appendix A. The test results indicate that sequences generated by Random Message Mode, Output Feedback Mode, Low Density Mode, and High Density Mode all pass the 15 randomness tests of NIST SP-800-22 [6]. It is concluded that there is no statistically difference between the tested sequences and ideal random sequences.

<!-- PDF page 18 -->

## 6 Feature Claims

(1) Innovativeness of the Hash Function

The efficiency of the hash function across different implementation platforms was considered in the design phase. In terms of software implementation, the state organization and round function structure of this hash function are highly conducive to parallel processing using the AVX instruction set. In terms of hardware implementation, the hash function as a whole is composed of highly regular linear transformations, non-linear transformations, and state rearrangement operations. This facilitates the construction of iterative implementations and provides the possibility for further partial unrolling optimizations.

(2) Simplicity of the Hash Function

By adopting Sponge construction and its variants, the overall structure is concise. The round function of the permutation does not rely on complex table lookup operations or large-scale conditional control logic. The round function mainly consists of XOR, (circular) shifts and non-linear transformations, making it easy to describe and implement.

(3) Flexibility of the Hash Function

The hash function allows for highly efficient and flexible implementations in both software and hardware environments.

(4) Implementation Advantages Across Different Platforms

This hash function demonstrates excellent implementation adaptability across various platforms. On general-purpose processor platforms, the round function can be conveniently mapped to the AVX instruction set, thereby enhancing the parallel processing capability of the software implementation. In hardware implementation, the data path is regular, making it suitable for constructing compact iterative implementations.

<!-- PDF page 19 -->

## References

[1] Institute of Commercial Cryptography Standards (ICCS), Next-Generation Commercial Cryptography (NGCC) Global Solicitation Activity. https://www.niccs.org.cn/symmbzyjy/

[2] Guido Bertoni, Joan Daemen, Michaël Peeters, Gilles Van Assche. Cryptographic Sponge Functions. 2011. http://sponge.noekeon.org/CSF-0.1.pdf

[3] Xiaoyang Dong, Shun Li, Phuong Pham, Guoyan Zhang. Quantum Attacks on Hash Constructions with Low Quantum Random Access Memory. ASIACRYPT (3), pp. 3-33, 2023.

[4] L.K. Grover. A fast quantum mechanical algorithm for database search. Proceedings of the twenty-eighth annual ACM symposium on Theory of computing. 1996: 212-219.

[5] Chun Guo, Kai Hu, Shuntian Jiang, Yanhong Fan, Yong Fu, Bart Preneel, Meiqin Wang. Permutation-Based Hash from Non-Idealized Assumptions: Adding Feeding-Forward to Sponge. https://eprint.iacr.org/2025/1006

[6] National Institute of Standards and Technology. A Statistical Test Suite for Random and Pseudorandom Number Generators for Cryptographic Applications. Technical Report Special Publication 800-22 Rev. 1a, National Institute of Standards and Technology, Gaithersburg, MD, 2010.

[7] Lingyue Qin, Jialiang Hua, Xiaoyang Dong, Hailun Yan, and Xiaoyun Wang. Meet-in-the-middle preimage attacks on sponge-based hashing. In EUROCRYPT 2023, Proceedings, Part IV, volume 14007, pages 158-188. Springer, 2023.

[8] Lingyue Qin, Boxin Zhao, Qingliang Hou, Keting Jia, Gaoli Wang, Xiaoyang Dong. Linear Cancellations in the MitM Attacks on Sponge Functions. IACR Trans. Symmetric Cryptol. 2025(3): 633-692, 2025.

<!-- PDF page 20 -->

## A Appendix: Randomness Tests of CHIME

To evaluate the output properties of the hash function under various input distribution environments, we tested four message input modes with different features: Random Message Mode, Output Feedback Mode, Low Density Mode, and High Density Mode. The sequences generated by each mode were subjected to the 15 randomness tests specified in NIST SP 800-22 [6].

1) The Frequency (Monobit) Test
2) Frequency Test within a Block
3) The Runs Test
4) Tests for the Longest-Run-of-Ones in a Block
5) The Binary Matrix Rank Test
6) The Discrete Fourier Transform (Spectral) Test
7) The Non-overlapping Template Matching Test
8) The Overlapping Template Matching Test
9) Maurer's "Universal Statistical" Test
10) The Linear Complexity Test
11) The Serial Test
12) The Approximate Entropy Test
13) The Cumulative Sums (Cusums) Test
14) The Random Excursions Test
15) The Random Excursions Variant Test

The specific testing purposes, methods, principles, and decision criteria are detailed in NIST SP 800-22 document [6]. We utilize the following methods to test randomness.

Suppose there are \(m\) sequences under test, each of length \(l\). The 15 tests listed above are applied to each sequence. For each test, \(m\) \(P\)-values and the proportion of sequences passing the test are generated. Based on these data, the following two methods are used to evaluate randomness.

**Method 1: Proportion of Passing Sequences**

Statistical testing was performed on the proportion of sequences passing the test. Let \(r\) denote the proportion of sequences passing the test. Let the significance level be \(\alpha = 0.01\), and \(\hat{p} = 1 - \alpha\). The data is considered to pass the randomness test at a confidence level of 0.01 if \(r \in \left[\hat{p} - 3\sqrt{\frac{\hat{p}(1-\hat{p})}{m}}, \hat{p} + 3\sqrt{\frac{\hat{p}(1-\hat{p})}{m}}\right]\).

**Method 2: Uniformity of** ***P-values***

Test whether the *P-values* are uniformly distributed over the interval \([0, 1]\). When all sequences under test are random, the *P-value*s should be uniformly distributed across \([0, 1]\). According to Pearson's theorem, a \(\chi^2\) (chi-square) goodness-of-fit test can be applied to evaluate the randomness of the *P-value* distribution. The method is as follows:

Divide the interval \([0, 1]\) into 10 equal sub-intervals: \([0, 0.1)\), \([0.1, 0.2)\), \(\ldots\), \([0.9, 1]\). Let \(F_i\) be the number of *P-values* falling into the \(i\)-th sub-interval. Then \(S_{obs} = \frac{\sum_{i=1}^{10} (F_i - \frac{m}{10})^2}{\frac{m}{10}}\) asymptotically follows a \(\chi^2\) distribution with 9 degrees of freedom, where \(m\) is the number of tested sequences. Therefore, if *P-value* \(= igamc\left(\frac{9}{2}, S_{obs}\right) \ge 0.0001\), the data is considered to pass the randomness test at a confidence level of 0.01. The definition of the function \(igamc\) is provided in the NIST SP 800-22 document.

**Note:** In the randomness test suite, the Non-overlapping Template Matching Test comprises 148 independent templates. At the set significance level of \(\alpha = 0.01\), the theoretical expected number of Type I errors (false rejections) is 1.48. Therefore, 1 to 2 failing templates is a reasonable deviation

<!-- PDF page 21 -->

and does not constitute valid evidence to conclude the sequence is non-random. Similarly, the theoretical expected number of Type I errors for the Random Excursions Variant Test is 0.18, so 1 failing template also falls within expected reasonable deviations.

To meet the statistical sample size requirements of the test suite, the total length of the generated sequences in this test was set to \(10^9\) bits, divided into 1,000 sequences of 1,000,000 bits each. CHIME-512 and CHIME-1024 were tested respectively.

#### A.0.1 Random Message Mode Testing

For CHIME-512 and CHIME-1024, random message sequences \(\{M_i\}\) of 512 bits and 448 bits were generated respectively. Their corresponding hash values \(H(M_i)\) were computed and concatenated to obtain 1,000 sequences of 1,000,000 bits. Randomness testing was performed on these sequences, and the results are shown in Table 14.

**Table 14:** Random Message Mode Test Results

| Test Item | CHIME-512 Test Data (*P-value* / Proportion) | CHIME-512 Conclusion | CHIME-1024 Test Data (*P-value* / Proportion) | CHIME-1024 Conclusion |
| --- | --- | --- | --- | --- |
| Frequency | 0.786830 / 997/1000 | Pass | 0.560545 / 993/1000 | Pass |
| Block Frequency | 0.869278 / 990/1000 | Pass | 0.832561 / 992/1000 | Pass |
| Cumulative Sums | \(\ge 0.639202\) / 2/2 | Pass | \(\ge 0.498313\) / 2/2 | Pass |
| Runs | 0.976266 / 994/1000 | Pass | 0.363593 / 991/1000 | Pass |
| Longest Run of Ones | 0.121616 / 993/1000 | Pass | 0.165340 / 993/1000 | Pass |
| Rank | 0.492436 / 991/1000 | Pass | 0.957612 / 992/1000 | Pass |
| FFT | 0.234373 / 989/1000 | Pass | 0.583145 / 987/1000 | Pass |
| Non-Overlapping Template | \(\ge 0.002154\) / 148/148 | Pass | \(\ge 0.006425\) / 147/148 | Pass(1 Item Fail) |
| Overlapping Template | 0.148653 / 987/1000 | Pass | 0.518106 / 981/1000 | Pass |
| Universal | 0.554420 / 982/1000 | Pass | 0.004365 / 989/1000 | Pass |
| Approximate Entropy | 0.878618 / 989/1000 | Pass | 0.589341 / 992/1000 | Pass |
| Random Excursions | \(\ge 0.082043\) / 8/8 | Pass | \(\ge 0.023835\) / 8/8 | Pass |
| Random Excursions Variant | \(\ge 0.043214\) / 18/18 | Pass | \(\ge 0.034234\) / 18/18 | Pass |
| Serial | \(\ge 0.419021\) / 2/2 | Pass | \(\ge 0.601766\) / 2/2 | Pass |
| Linear Complexity | 0.119508 / 993/1000 | Pass | 0.448424 / 988/1000 | Pass |

The test results indicate that the sequences generated in random message mode passed all 15 tests, showing no significant difference between the tested sequences and true random sequences.

#### A.0.2 Output Feedback Mode Testing

The operation of the output feedback mode is illustrated in Figure 8:

**Figure 8:** Output Feedback Mode

> **[Figure description]** Block diagram of the output feedback mode with two boxes and an output label, left to right: a rectangular box labelled "M", a rounded-corner box labelled "Hash", and the label "Output" (italic). Connections: (1) an arrow from the right edge of "M" to the left edge of "Hash"; (2) an arrow from the right edge of "Hash" to the label "Output" (the hash output); (3) a feedback line from the top of "Hash" (centre) going straight up, then horizontally left, then down with an arrowhead into the top of "M", so the Hash output is fed back as the next input M.

For CHIME-512 and CHIME-1024, random message sequences \(M_i\) of 512 bits and 448 bits were respectively generated. Operating in the output feedback mode, the hash value output from the previous round was used as the input for the current round. The iterations were performed, and the hash values were concatenated into a single sequence. From this, 1,000 sequences of 1,000,000 bits were obtained for testing. The randomness test results are shown in Table 15.

The test results indicate that the sequences generated in output feedback mode passed all 15 tests, showing no significant difference between the tested sequences and true random sequences.

<!-- PDF page 22 -->

**Table 15:** Output Feedback Mode Test Results

| Test Item | CHIME-512 Test Data (*P-value* / Proportion) | CHIME-512 Conclusion | CHIME-1024 Test Data (*P-value* / Proportion) | CHIME-1024 Conclusion |
| --- | --- | --- | --- | --- |
| Frequency | 0.781106 / 990/1000 | Pass | 0.373625 / 985/1000 | Pass |
| Block Frequency | 0.875539 / 991/1000 | Pass | 0.597620 / 992/1000 | Pass |
| Cumulative Sums | \(\ge 0.337688\) / 2/2 | Pass | \(\ge 0.130369\) / 2/2 | Pass |
| Runs | 0.761719 / 996/1000 | Pass | 0.289667 / 985/1000 | Pass |
| Longest Run of Ones | 0.498313 / 992/1000 | Pass | 0.591409 / 985/1000 | Pass |
| Rank | 0.104993 / 990/1000 | Pass | 0.729870 / 992/1000 | Pass |
| FFT | 0.046568 / 984/1000 | Pass | 0.006710 / 980/1000 | Pass |
| Non-Overlapping Template | \(\ge 0.001138\) / 147/148 | Pass(1 Item Fail) | \(\ge 0.000663\) / 146/148 | Pass(2 Items Fail) |
| Overlapping Template | 0.786830 / 984/1000 | Pass | 0.068571 / 992/1000 | Pass |
| Universal | 0.012650 / 985/1000 | Pass | 0.246750 / 984/1000 | Pass |
| Approximate Entropy | 0.084037 / 987/1000 | Pass | 0.099513 / 990/1000 | Pass |
| Random Excursions | \(\ge 0.011077\) / 8/8 | Pass | \(\ge 0.110595\) / 8/8 | Pass |
| Random Excursions Variant | \(\ge 0.067569\) / 18/18 | Pass | \(\ge 0.000997\) / 17/18 | Pass(1 Item Fail) |
| Serial | \(\ge 0.494392\) / 2/2 | Pass | \(\ge 0.011959\) / 2/2 | Pass |
| Linear Complexity | 0.936823 / 989/1000 | Pass | 0.820143 / 988/1000 | Pass |

#### A.0.3 Low Density Mode Testing

For CHIME-512 and CHIME-1024, low density message sequences \(\{M_i\}\) (message strings with Hamming weights of 0, 1, 2, and 3) of 512 bits and 448 bits were generated respectively for hashing. The hash values were concatenated into a single sequence, resulting in 1,000 sequences of 1,000,000 bits. Randomness testing was performed on these sequences, and the test results are shown in Table 16.

**Table 16:** Low Density Mode Test Results

| Test Item | CHIME-512 Test Data (*P-value* / Proportion) | CHIME-512 Conclusion | CHIME-1024 Test Data (*P-value* / Proportion) | CHIME-1024 Conclusion |
| --- | --- | --- | --- | --- |
| Frequency | 0.476911 / 989/1000 | Pass | 0.482707 / 992/1000 | Pass |
| Block Frequency | 0.723804 / 990/1000 | Pass | 0.610070 / 987/1000 | Pass |
| Cumulative Sums | \(\ge 0.566688\) / 2/2 | Pass | \(\ge 0.345650\) / 2/2 | Pass |
| Runs | 0.715679 / 990/1000 | Pass | 0.848027 / 991/1000 | Pass |
| Longest Run of Ones | 0.686955 / 986/1000 | Pass | 0.431754 / 987/1000 | Pass |
| Rank | 0.593478 / 986/1000 | Pass | 0.906069 / 996/1000 | Pass |
| FFT | 0.028625 / 989/1000 | Pass | 0.279844 / 991/1000 | Pass |
| Non-Overlapping Template | \(\ge 0.001895\) / 148/148 | Pass | \(\ge 0.003473\) / 148/148 | Pass |
| Overlapping Template | 0.319084 / 987/1000 | Pass | 0.358641 / 992/1000 | Pass |
| Universal | 0.672470 / 986/1000 | Pass | 0.488534 / 989/1000 | Pass |
| Approximate Entropy | 0.821937 / 990/1000 | Pass | 0.203351 / 988/1000 | Pass |
| Random Excursions | \(\ge 0.202617\) / 8/8 | Pass | \(\ge 0.207730\) / 8/8 | Pass |
| Random Excursions Variant | \(\ge 0.038695\) / 18/18 | Pass | \(\ge 0.035174\) / 18/18 | Pass |
| Serial | \(\ge 0.355364\) / 2/2 | Pass | \(\ge 0.429923\) / 2/2 | Pass |
| Linear Complexity | 0.765632 / 988/1000 | Pass | 0.229559 / 990/1000 | Pass |

The test results indicate that the sequences generated in low density mode passed all 15 tests, showing no significant difference between the tested sequences and true random sequences.

<!-- PDF page 23 -->

#### A.0.4 High Density Mode Testing

For CHIME-512 and CHIME-1024, high density message sequences \(\{M_i\}\) (message strings with Hamming weights of 512, 511, 510, 509) of 512 bits and (message strings with Hamming weights of 448, 447, 446, 445) of 448 bits were respectively generated for hashing. The hash values were concatenated into a single sequence, yielding 1,000 sequences of 1,000,000 bits. Randomness testing was performed on these sequences, and the test results are shown in Table 17.

**Table 17:** High Density Mode Test Results

| Test Item | CHIME-512 Test Data (*P-value* / Proportion) | CHIME-512 Conclusion | CHIME-1024 Test Data (*P-value* / Proportion) | CHIME-1024 Conclusion |
| --- | --- | --- | --- | --- |
| Frequency | 0.190654 / 986/1000 | Pass | 0.051281 / 990/1000 | Pass |
| Block Frequency | 0.880145 / 991/1000 | Pass | 0.260930 / 982/1000 | Pass |
| Cumulative Sums | \(\ge 0.081013\) / 2/2 | Pass | \(\ge 0.204439\) / 2/2 | Pass |
| Runs | 0.670396 / 992/1000 | Pass | 0.248014 / 994/1000 | Pass |
| Longest Run of Ones | 0.645448 / 985/1000 | Pass | 0.524101 / 989/1000 | Pass |
| Rank | 0.603841 / 989/1000 | Pass | 0.548314 / 987/1000 | Pass |
| FFT | 0.457825 / 988/1000 | Pass | 0.887645 / 983/1000 | Pass |
| Non-Overlapping Template | \(\ge 0.005017\) / 148/148 | Pass | \(\ge 0.004495\) / 147/148 | Pass(1 Item Fail) |
| Overlapping Template | 0.948298 / 989/1000 | Pass | 0.282626 / 988/1000 | Pass |
| Universal | 0.373625 / 990/1000 | Pass | 0.570792 / 985/1000 | Pass |
| Approximate Entropy | 0.231956 / 986/1000 | Pass | 0.124476 / 991/1000 | Pass |
| Random Excursions | \(\ge 0.006813\) / 8/8 | Pass | \(\ge 0.003577\) / 8/8 | Pass |
| Random Excursions Variant | \(\ge 0.003236\) / 18/18 | Pass | \(\ge 0.105618\) / 18/18 | Pass |
| Serial | \(\ge 0.160805\) / 2/2 | Pass | \(\ge 0.244236\) / 2/2 | Pass |
| Linear Complexity | 0.221317 / 993/1000 | Pass | 0.047478 / 986/1000 | Pass |

The test results indicate that the sequences generated in high density mode passed all 15 tests, showing no significant difference between the tested sequences and true random sequences.
