# Kairos Collusion Elevation: 3-Hop Bidirectional Depth-Decaying Graph Audit Elevation

**Version:** `1.0.0`  
**License:** MIT (`SPDX-License-Identifier: MIT`)  
**Canonical Conformance SHA-256:** `9c2608924c2788cade094db2badcda495902ecacc39fe6932c417a01531ae84b` (`1,250` bytes, `42` fields, `7/7` languages byte-for-byte identical)

---

## Abstract

Peer-to-peer compute, storage, and oracle networks routinely rely on probabilistic spot-auditing to verify execution without paying full replication cost on every job. When an adversary controls a coordinated subtree of identities—an upstream sponsor, intermediate lieutenants, and leaf Sybil workers—**leaf-only slashing and leaf-only audit elevation fail**: catching a single leaf worker leaves its siblings, parent sponsor, and descendants operating at baseline audit rates (e.g., `8%`), allowing the remaining cartel members to harvest unverified payouts before detection.

Conversely, **unbounded graph-wide elevation** turns a single misconfiguration or localized fault into a network-wide false-positive audit storm, collapsing throughput across honest peers arbitrarily far from the fault.

This paper formally specifies **Kairos Collusion Elevation (`v1.0.0`)**: a deterministic, zero-dependency, 3-hop bidirectional depth-decaying breadth-first search (BFS) audit elevation mechanism (`50% / 25% / 12.5%` decay across ancestors, siblings, uncles, and descendants). We prove four structural theorems:

1. **Bidirectional BFS Depth-Decay Theorem**: Exact integer boost propagation $\text{boost}(h) = \lfloor B_0 / 2^h \rfloor$ for $1 \le h \le \min(H_{\max}, 30)$ and $0$ otherwise.
2. **Shift-Wrap Immunity Theorem**: Unconditional elimination of modulo-32 right-shift wraparound (`x >> 32 == x >> 0`) in JavaScript/TypeScript and Java, shift-width undefined behavior in ISO C11/C++20, and overflow panics in Rust when $H_{\max} > 30$.
3. **Containment Radius Bound**: Strict hop-4 zero-leakage containment ($h \ge 4 \implies \text{boost}(h) = 0$ at default $H_{\max} = 3$) bounding the blast radius of any single fault and eliminating global false-positive storms.
4. **Cycle-Safe Shortest-Path Determinism & 7-Language Parity**: Exact equivalence across directed invitation trees and general cyclic undirected graphs, with 0-byte `diff -u` conformance across JavaScript/TypeScript (ESM), Java 21, ISO C11, C++20, Go, Rust, and Python 3.

---

## 1. Motivation: Why Leaf-Only Auditing Fails Against Coordinated Cartel Subtrees

Consider a decentralized verification mesh where graduated honest workers are spot-audited at baseline rate $r_0 = 800\text{ bps}$ (`8.00%`). Suppose an adversary builds a 3-tier cartel subtree rooted at a compromised sponsor $S$:

```
             root (sponsor, hop 2 from leaf-a1)
            /    \
         lt-a    lt-b (uncle, hop 3 from leaf-a1)
        /    \       \
   leaf-a1  leaf-a2   leaf-b1 (cousin, hop 4 -> contained at 0)
      |
   sub-a1 (child, hop 1 from leaf-a1)
      |
  deep-a1 (grandchild, hop 2 from leaf-a1)
```

Suppose `leaf-a1` submits a fraudulent result and is caught by an audit:

- **Under leaf-only elevation**: Only `leaf-a1`'s audit rate increases (e.g., `+2,500 bps` to `3,300 bps` or `10,000 bps`). Its parent lieutenant `lt-a`, sibling `leaf-a2`, child `sub-a1`, grandchild `deep-a1`, and sponsor `root` all remain at `800 bps` (`8.00%`). Over $k$ siblings executing simultaneously, the adversary expects $(1 - 0.08) = 92\%$ of sibling jobs to escape inspection on the first wave, and if `leaf-a1` was a disposable burner leaf, the upstream sponsor `root` and sibling farm absorb zero additional scrutiny.
- **Under ancestor-only (unidirectional upward) elevation**: Raising only `lt-a` and `root` still leaves `leaf-a2` (sibling), `sub-a1` (child), and `deep-a1` (grandchild) at `800 bps`. A cartel that splits execution across sibling leaves or delegates downward to newly spawned sub-leaves completely bypasses upward-only flags.
- **Under 3-hop bidirectional elevation**: A single caught fault at `leaf-a1` with $B_0 = 2{,}500\text{ bps}$ immediately propagates across shortest-path graph distance in **both** directions:
  - **Hop 1 (`50%`, `+1,250 bps`)**: Parent `lt-a` and child `sub-a1` jump from `8.00%` to `20.50%`.
  - **Hop 2 (`25%`, `+625 bps`)**: Grandparent `root`, **sibling** `leaf-a2`, and grandchild `deep-a1` jump from `8.00%` to `14.25%`.
  - **Hop 3 (`12.5%`, `+312 bps`)**: Uncle `lt-b` jumps from `8.00%` to `11.12%`.
  - **Hop 4 (`0%`, `+0 bps`)**: Cousin `leaf-b1` and all peers at distance $h \ge 4$ receive strictly `0 bps`.

If multiple siblings defect concurrently, their hop-2 boosts stack additively (`+625 bps` each, saturating cleanly at `10,000 bps`), causing the entire colluding cluster to converge rapidly toward `100%` audit coverage without disturbing unrelated regions of the network.

---

## 2. Formal Graph Model & Notation

Let $G = (V, E_{\text{inv}}, E_{\text{und}})$ be a finite affiliation graph where:

- $V$ is the set of valid peer identifiers (`1..128` UTF-8 bytes after ASCII whitespace trimming, containing neither `|` nor NUL `\0`).
- $E_{\text{inv}} \subseteq V \times V$ is a set of directed invitation edges $(p, c)$ with $p \ne c$ and at most one parent per invitee: $\forall c \in V,\ |\{p \in V : (p, c) \in E_{\text{inv}}\}| \le 1$.
- $E_{\text{und}} \subseteq \{\{u, v\} \subseteq V : u \ne v\}$ is a set of idempotent undirected affiliation edges (which may contain arbitrary cycles, chords, and cliques).

For each vertex $u \in V$, define its **deterministic ordered neighborhood** $N(u)$ as the duplicate-free ordered sequence:

$$N(u) = \text{dedup}\Big([\,\text{parent}(u)\,] \;\Vert\; \text{children}(u) \;\Vert\; \text{undirected}(u)\Big)$$

where $\text{children}(u)$ and $\text{undirected}(u)$ preserve exact insertion order. Every vertex $u \in V$ maintains integer audit state in basis points (`1 bps = 0.01%`, $D = 10{,}000$):

- Baseline audit rate $r_{\text{base}}(u) \in [0, D]$ (default `800 bps`).
- Accumulated elevation boost $b(u) \in [0, D]$ (initially `0`).
- Effective audit rate:

$$r_{\text{eff}}(u) = \min\big(D,\; r_{\text{base}}(u) + b(u)\big)$$

---

## 3. Bidirectional BFS Depth-Decay Theorem

### Definition 3.1 (Hop Boost Function)

Given initial slash boost $B_0 \in \mathbb{Z}$, hop depth $h \in \mathbb{Z}$, and configured horizon $H_{\max} \in \mathbb{Z}_{>0}$, define:

$$\text{boost}(B_0, h, H_{\max}) = \begin{cases} \left\lfloor \dfrac{B_0}{2^h} \right\rfloor & \text{if } B_0 > 0 \text{ and } 1 \le h \le \min(H_{\max}, 30) \\ 0 & \text{otherwise} \end{cases}$$

### Theorem 3.1 (Bidirectional BFS Shortest-Path Depth Decay)

Let $o \in V$ be the slashed origin peer and let $d_G(o, v)$ denote the unweighted shortest-path distance from $o$ to $v$ in the underlying undirected view of $G$ (treating every $(p, c) \in E_{\text{inv}}$ and $\{u, v\} \in E_{\text{und}}$ as traversable in both directions). Let $H_{\text{eff}} = \min(H_{\max}, 30, \lfloor \log_2 B_0 \rfloor)$ for $B_0 \ge 1$ (and $0$ for $B_0 \le 0$).

Then Algorithm `computeBidirectionalElevation(o, B_0)`:

1. Visits every vertex $v \in V \setminus \{o\}$ with $1 \le d_G(o, v) \le H_{\text{eff}}$ **exactly once**.
2. Assigns vertex $v$ the exact boost $\text{boost}(B_0, d_G(o, v), H_{\max}) = \lfloor B_0 / 2^{d_G(o, v)} \rfloor \ge 1$.
3. Never visits or elevates $o$ itself as a propagated target, nor any vertex $v$ with $d_G(o, v) > H_{\text{eff}}$.
4. Emits targets in strictly non-decreasing order of $d_G(o, v)$ and strictly deterministic order within each depth layer.
5. Terminates in $O(|V_{\le H_{\text{eff}}}| + |E_{\le H_{\text{eff}}}|)$ time regardless of cycles in $G$.

**Proof.** Standard FIFO queue BFS initialized with $\text{visited} = \{o\}$ and $Q = [(o, 0)]$ maintains the invariant that queue depths are monotonically non-decreasing and every vertex $v$ is inserted into $\text{visited}$ at its minimum unweighted path distance $d_G(o, v)$. When dequeuing $(u, d)$, expansion halts if $d \ge H_{\max}$ or if $\text{boost}(B_0, d + 1, H_{\max}) = 0$. Since $d + 1 \le 30$ and $B_0 / 2^{d+1} \ge 1 \iff d + 1 \le \lfloor \log_2 B_0 \rfloor$, the frontier expands if and only if $d + 1 \le H_{\text{eff}}$. Because each vertex enters $\text{visited}$ at most once, cycles and parallel paths are pruned in $O(1)$ amortized check without re-enqueueing, guaranteeing termination and exact shortest-path attribution (e.g., if a chord creates a path of length 2 alongside a path of length 3, BFS always discovers the node at depth 2 and assigns $\lfloor B_0 / 4 \rfloor$). Determinism follows immediately from iterating the fixed insertion-ordered sequence $N(u)$ at each step. $\square$

### Corollary 3.2 (Canonical 8-Node Chain `n0..n7`)

On the 8-node invitation chain $n_0 \to n_1 \to n_2 \to n_3 \to n_4 \to n_5 \to n_6 \to n_7$ with $H_{\max} = 3$, $B_0 = 2{,}500$, and $r_{\text{base}} = 800$, slashing $n_3$ elevates exactly `6` peers in deterministic order:

| Peer | Direction from `n3` | Shortest Distance $h$ | Decay Factor | Boost Added (`bps`) | Effective Rate (`bps`) |
| --- | --- | --- | --- | --- | --- |
| `n3` | Origin | `0` | `100.0%` | `+2,500` | `3,300` |
| `n2` | Parent (ancestor) | `1` | `50.0%` | `+1,250` | `2,050` |
| `n4` | Child (descendant) | `1` | `50.0%` | `+1,250` | `2,050` |
| `n1` | Grandparent | `2` | `25.0%` | `+625` | `1,425` |
| `n5` | Grandchild | `2` | `25.0%` | `+625` | `1,425` |
| `n0` | Great-grandparent | `3` | `12.5%` | `+312` | `1,112` |
| `n6` | Great-grandchild | `3` | `12.5%` | `+312` | `1,112` |
| `n7` | 4th descendant | `4` | `0.0%` (contained) | `+0` | `800` |

---

## 4. Shift-Wrap Immunity Proof (`nextDepth >= 31 -> 0`)

A subtle, dangerous cross-language vulnerability arises whenever depth-decay halving is naively written as `initialBoostBps >> nextDepth` without bounding `nextDepth`:

| Language | Behavior of `initialBoostBps >> 32` (32-bit signed `int`) | Security Consequence |
| --- | --- | --- |
| **Java 21** | JLS §15.19 masks right-hand operand by `& 0x1f`: `x >> 32 == x >> 0 == x` | Boost **wraps back to 100%** at depth 32, propagating indefinitely down deep graphs! |
| **JavaScript / TypeScript** | ECMA-262 §13.10.2 masks shift count by `& 0x1f` and converts LHS via `ToInt32`: `x >> 32 == x` | Identical catastrophic 100% boost resurgence at depth 32, plus sign corruption at `0x80000000`. |
| **ISO C11 / C++20** | ISO/IEC 9899 §6.5.7: shift count $\ge$ width of promoted left operand is **Undefined Behavior** | UBSan abort, compiler miscompilation, or architecture-dependent wraparound (x86-64 `sar` masks `% 32`; ARM64 `asr` masks `% 32`). |
| **Rust** | Debug builds **panic** (`attempt to shift right with overflow`); release builds mask `% 32` | Remote denial-of-service crash in debug/checked builds or silent wraparound in `--release`. |
| **Go** | `int32(x) >> 32` yields `0` for positive `x`, diverging from JS/Java/C if unguarded | Cross-language consensus split! |

### Theorem 4.1 (Shift-Wrap & UB Immunity)

For every signed 32-bit positive integer $B_0 \in [1, 2^{31} - 1]$ (`0x00000001..0x7FFFFFFF`) and every hop depth $h \ge 31$:

$$\left\lfloor \frac{B_0}{2^h} \right\rfloor \le \left\lfloor \frac{2^{31} - 1}{2^{31}} \right\rfloor = 0$$

Enforcing the precondition guard:

```text
if initialBoostBps <= 0 or maxFlagDepth <= 0 or depth < 1 or depth > maxFlagDepth or depth >= 31:
    return 0
```

prior to executing any bit shift guarantees:

1. **Mathematical Exactness**: For every $B_0 \in [1, 2^{31}-1]$ and $h \in [1, 30]$, logical/arithmetic right-shift $B_0 \gg h$ equals $\lfloor B_0 / 2^h \rfloor$ with zero rounding error. At the extreme boundary $B_0 = \text{0x40000000} = 2^{30}$ and $H_{\max} = 40$:
   - Depth `1`: $2^{30} \gg 1 = 2^{29} = 536{,}870{,}912$.
   - Depth `30`: $2^{30} \gg 30 = 1$.
   - Depth `31`: guard triggers $\implies 0$, halting BFS cleanly at exactly `30` targets.
   - Depth `32..40`: direct calls `computeHopBoostBps(0x40000000, d, 40)` return strictly `0` (zero modulo-32 resurgence).
2. **Zero Undefined Behavior**: Whenever a shift executes in C11, C++20, Go, Rust, or Java, the shift operand is provably strictly positive ($B_0 > 0$) and the shift amount satisfies $1 \le h \le 30 < 32$.
3. **JavaScript Safe-Integer Parity**: Using `Math.floor(b / (2 ** h))` behind the identical `h >= 31 -> 0` guard matches 32-bit unsigned shift bit-for-bit on all $B_0 \in [1, 2^{31}-1]$ while also avoiding 32-bit `ToInt32` truncation in JS. $\square$

---

## 5. Containment Radius Bound & False-Positive Storm Prevention

In large production peer-to-peer graphs with maximum branching factor $\Delta \ge 2$, the number of nodes within BFS radius $H$ grows exponentially as $O(\Delta^H)$.

### Theorem 5.1 (Blast-Radius & Aggregate Audit Load Bound)

Let every vertex in $G$ have degree at most $\Delta$ and let a single fault inject initial boost $B_0 \le D$ with default horizon $H_{\max} = 3$. Then:

1. **Strict Hop-4 Containment**: Every peer $v$ with $d_G(o, v) \ge 4$ receives strictly $\Delta b(v) = 0$.
2. **Bounded Affected Set**: At most $\Delta$ peers exist at hop 1, at most $\Delta(\Delta - 1)$ at hop 2, and at most $\Delta(\Delta - 1)^2$ at hop 3.
3. **Bounded Aggregate Network Audit Overhead**: The total incremental audit probability mass $\Delta M$ injected into the entire network by a single slash is bounded by:

$$\Delta M \le B_0 \left( 1 + \frac{\Delta}{2} + \frac{\Delta(\Delta - 1)}{4} + \frac{\Delta(\Delta - 1)^2}{8} \right)$$

For a bounded-degree invitation tree with $\Delta = 5$ and $B_0 = 2{,}500\text{ bps}$ (`0.25` expected extra audits per job), the entire network overhead of one slash is strictly localized to at most `106` neighboring peers (`1 + 5 + 20 + 80`), and **zero** peers outside distance 3 ever incur elevated audit latency—even in a `100,000`-node network.

In contrast, if elevation propagated without a strict hop boundary (or suffered depth-32 shift wraparound), a single noisy fault in a connected expander graph of diameter $O(\log |V|)$ would elevate $100\%$ of honest peers, creating a self-reinforcing audit storm.

---

## 6. Saturation (`10,000 bps`) and Clean-Audit Decay (`-250 bps`)

### 6.1 Overflow-Free Saturation at `10,000 bps`

Repeated slashes against a peer or its neighborhood must never overflow 32-bit integers or exceed `100.00%` (`10,000 bps`). Every boost update uses headroom-clamped saturating addition:

$$\text{satAdd}(c, \delta) = \begin{cases} c & \text{if } \delta \le 0 \\ D & \text{if } \delta \ge D - c \\ c + \delta & \text{otherwise} \end{cases}$$

Because $c \in [0, D]$, $D - c \in [0, 10{,}000]$, so $c + \delta$ is never evaluated unless $c + \delta < D \le 10{,}000$, making signed 32-bit overflow mathematically impossible even for $\delta = 2^{31} - 1$.

### 6.2 Linear Clean-Audit Decay (`-250 bps`)

Honest neighbors that were transiently elevated by a rogue relative recover autonomously by completing verified clean audits. Each clean audit reduces `auditBoostBps` by $\gamma = 250\text{ bps}$ (default), clamped at `0`:

$$b'(u) = \max\big(0,\; b(u) - \gamma\big)$$

Recovery time from a single neighbor slash ($B_0 = 2{,}500\text{ bps}$) scales inversely with graph distance:

| Distance $h$ from Slashed Peer | Boost Added (`bps`) | Clean Audits Needed to Return to `0` (`-250 bps`/clean) |
| --- | --- | --- |
| `0` (Origin) | `+2,500` | `10` clean audits |
| `1` (Parent / Child) | `+1,250` | `5` clean audits |
| `2` (Grandparent / Sibling / Grandchild) | `+625` | `3` clean audits (`625 -> 375 -> 125 -> 0`) |
| `3` (Great-grandparent / Uncle / Great-grandchild) | `+312` | `2` clean audits (`312 -> 62 -> 0`) |
| `4+` (Contained) | `+0` | `0` clean audits |

An innocent peer at hop 3 clears its entire transient boost in just **2 clean verified jobs**, while an active cartel origin that accumulates 5 consecutive slashes (`10,000 bps` saturation) requires **40 clean verified jobs** to shed its boost back to baseline.

---

## 7. 7-Language Byte-for-Byte Conformance Proof

To guarantee consensus safety in heterogeneous multi-language deployments, `kairos-collusion-elevation` ships **seven independent zero-dependency implementations**:

1. **JavaScript / TypeScript (ESM npm package)** — `src/index.mjs`, `src/index.d.ts`
2. **Java 21** — `java21/src/main/java/org/kairos/elevation/KairosCollusionElevation.java`
3. **ISO C11** — `c11/kairos_collusion_elevation.c`
4. **C++20** — `cpp20/kairos_collusion_elevation.cpp`
5. **Go (`go 1.22`)** — `go/elevation.go`, `go/cmd/emit/main.go`
6. **Rust** — `rust/kairos_collusion_elevation.rs`
7. **Python 3** — `python/kairos_collusion_elevation.py`

All seven execute the identical 6-scenario canonical test suite (8-node chain, cartel subtree, 37-node shift-wrap chain, cyclic undirected graph with chord, 5x saturation + 13x clean decay, and identifier/boundary guards) and serialize a 42-field canonical JSON proof record. Running `bash scripts/verify_all.sh` verifies:

- `diff -u` is **0 bytes** between JavaScript/ESM and every other language (`java21`, `c11`, `cpp20`, `go`, `rust`, `py`).
- Exact 42/42 field and strict type match against `vectors/collusion_elevation_vectors.json`.
- Exact canonical byte length (`1,250` bytes) and SHA-256 digest:
  `9c2608924c2788cade094db2badcda495902ecacc39fe6932c417a01531ae84b`.

---

## 8. References

1. Douceur, J. R. (2002). *The Sybil Attack*. IPTPS 2002.
2. Cormen, T. H., Leiserson, C. E., Rivest, R. L., & Stein, C. (2022). *Introduction to Algorithms* (4th ed.), Chapter 20 (Breadth-First Search).
3. Gosling, J., et al. *The Java Language Specification, Java SE 21 Edition*, §15.19 (Shift Operators).
4. ECMA International. *ECMAScript Language Specification (ECMA-262)*, §13.10.2 (Signed Right Shift Operator `>>`).
5. ISO/IEC 9899:2011 (C11), §6.5.7 (Bitwise Shift Operators).
