# kairos-collusion-elevation

**3-Hop Bidirectional Depth-Decaying Graph Collusion Audit Elevation (`50% / 25% / 12.5%`)**

[![CI](https://github.com/daster79/kairos-collusion-elevation/actions/workflows/ci.yml/badge.svg)](https://github.com/daster79/kairos-collusion-elevation/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/kairos-collusion-elevation)](https://www.npmjs.com/package/kairos-collusion-elevation)
[![Release v1.0.0](https://img.shields.io/badge/release-v1.0.0-blue)](https://github.com/daster79/kairos-collusion-elevation/releases/tag/v1.0.0)
[![Go Reference](https://pkg.go.dev/badge/github.com/daster79/kairos-collusion-elevation/go.svg)](https://pkg.go.dev/github.com/daster79/kairos-collusion-elevation/go)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](package.json)
[![7-Language Parity](https://img.shields.io/badge/conformance-7%2F7%20languages%20byte--for--byte-success.svg)](vectors/collusion_elevation_vectors.json)

- **npm package (Node.js / TypeScript ESM + `.d.ts`):** https://www.npmjs.com/package/kairos-collusion-elevation (`npm install kairos-collusion-elevation`)
- **GitHub release & `SHA256SUMS.txt`:** https://github.com/daster79/kairos-collusion-elevation/releases/tag/v1.0.0
- **Go module (`go/v1.0.0`):** `go get github.com/daster79/kairos-collusion-elevation/go@v1.0.0`
- **Formal whitepaper & proofs:** [`WHITEPAPER.md`](./WHITEPAPER.md) | **Tests & findings:** [`TESTS_AND_FINDINGS.md`](./TESTS_AND_FINDINGS.md)

`kairos-collusion-elevation` (`v1.0.0`) is a zero-dependency, clean-room MIT-licensed reference library and 7-language conformance suite implementing deterministic **3-hop bidirectional depth-decaying graph collusion audit elevation**:

- **Bidirectional Reach**: Propagates audit probability boosts simultaneously across **ancestors, siblings, uncles, and descendants** (and arbitrary undirected affiliation graphs) at `50% / 25% / 12.5%` decay:
  $$\text{boost}(h) = \left\lfloor \frac{B_0}{2^h} \right\rfloor \quad \text{for } 1 \le h \le \min(H_{\max}, 30),\quad 0 \text{ otherwise}$$
- **Strict Hop-4 Containment**: Peers at shortest-path distance $h \ge 4$ (at default `maxFlagDepth = 3`) receive strictly `0 bps`, preventing localized faults from triggering network-wide false-positive audit storms.
- **Shift-Wrap & UB Immunity (`depth >= 31 -> 0`)**: Closes modulo-32 right-shift wraparound (`x >> 32 == x >> 0`) in JavaScript/TypeScript and Java, undefined behavior in ISO C11/C++20, and overflow panics in Rust—even when configured with `maxFlagDepth = 40` and `initialBoostBps = 0x40000000`.
- **Cycle-Safe Deterministic Shortest-Path BFS**: Handles invitation trees (`addInvite`) and general cyclic undirected graphs (`addEdge`) with identical deterministic peer traversal order across all 7 languages.
- **10,000 bps Saturation & `-250 bps` Clean Decay**: Overflow-free saturating boost accumulation capped at `10,000 bps` (`100.00%`) and linear per-clean-audit decay (`-250 bps`, floor `0`).
- **7/7 Byte-for-Byte Polyglot Parity**: JavaScript/TypeScript ESM, Java 21, ISO C11, C++20, Go, Rust, and Python 3 emit the exact same `1,250`-byte canonical JSON (`SHA-256: 9c2608924c2788cade094db2badcda495902ecacc39fe6932c417a01531ae84b`).

---

## Quick Start (Node.js 20+ / TypeScript ESM)

```bash
npm install kairos-collusion-elevation
```

```ts
import {
  BPS_DENOMINATOR,
  DEFAULT_CLEAN_DECAY_BPS,
  DEFAULT_INITIAL_BOOST_BPS,
  DEFAULT_MAX_FLAG_DEPTH,
  CollusionAuditGraph,
  computeHopBoostBps,
} from "kairos-collusion-elevation";

// Build an 8-node invitation chain: n0 -> n1 -> ... -> n7
const graph = new CollusionAuditGraph({ maxFlagDepth: DEFAULT_MAX_FLAG_DEPTH });
for (let i = 0; i < 7; i += 1) {
  graph.addInvite(`n${i}`, `n${i + 1}`);
}

// Slash n3 with +2,500 bps (+25.00%): propagates 3 hops in both directions
const res = graph.applyElevation("n3", DEFAULT_INITIAL_BOOST_BPS);
console.log(res.propagatedPeers); // 6
// n2 (+1250), n4 (+1250), n1 (+625), n5 (+625), n0 (+312), n6 (+312), n7 (+0)
console.log(graph.getBoostBps("n2"), graph.getBoostBps("n4")); // 1250 1250
console.log(graph.getBoostBps("n1"), graph.getBoostBps("n5")); // 625 625
console.log(graph.getBoostBps("n0"), graph.getBoostBps("n6")); // 312 312
console.log(graph.getBoostBps("n7"));                          // 0 (strict hop-4 containment)

// Clean verified audits decay boost linearly (-250 bps per clean audit, floor 0)
const decay = graph.recordCleanAudit("n2", DEFAULT_CLEAN_DECAY_BPS);
console.log(decay.auditBoostBpsAfter); // 1000

// Shift-wrap immune even when maxFlagDepth > 31
console.log(computeHopBoostBps(0x40000000, 30, 40)); // 1
console.log(computeHopBoostBps(0x40000000, 31, 40)); // 0
console.log(computeHopBoostBps(0x40000000, 32, 40)); // 0 (no >> 32 wraparound)
console.log(BPS_DENOMINATOR);                        // 10000
```

---

## Exported JavaScript / TypeScript API

| Export | Type / Default | Description |
| --- | --- | --- |
| `BPS_DENOMINATOR` | `10_000` | `100.00%` in basis points (saturation cap for boosts and effective audit rates). |
| `DEFAULT_MAX_FLAG_DEPTH` | `3` | Default BFS propagation horizon (hop 4 strictly contained at `0 bps`). |
| `DEFAULT_INITIAL_BOOST_BPS` | `2_500` | Default initial slash boost (`+25.00%`). |
| `DEFAULT_CLEAN_DECAY_BPS` | `250` | Default per-clean-audit boost decay (`-2.50%`). |
| `DEFAULT_BASE_AUDIT_RATE_BPS` | `800` | Default baseline audit rate (`8.00%`). |
| `MAX_PEER_ID_LEN` | `128` | Maximum trimmed peer ID length in UTF-8 bytes. |
| `computeHopBoostBps(initialBoostBps, depth, maxFlagDepth?)` | Function | Computes $\lfloor B_0 / 2^h \rfloor$ for $1 \le h \le \min(H_{\max}, 30)$, else `0`. |
| `CollusionAuditGraph` | Class | Supports `addPeer`, `addInvite`, `addEdge`, `getParent`, `getChildren`, `getNeighbors`, `peerIds`, `peerCount`, `getPeerState`, `getBoostBps`, `getAuditRateBps`, `computeBidirectionalElevation`, `applyElevation`, `recordCleanAudit`. |

---

## 7-Language Repository Layout & Zero-Dependency Matrix

Every language implementation uses **only its language standard library** (zero third-party runtime packages, JARs, or crates):

| Language | Implementation Path | Verification Command |
| --- | --- | --- |
| **JavaScript / TypeScript (ESM)** | `src/index.mjs`, `src/index.d.ts`, `test/` | `node --test test/*.test.mjs && node test/emit_conformance.mjs` |
| **Java 21** | `java21/src/main/java/org/kairos/elevation/KairosCollusionElevation.java` | `javac --release 21 -Xlint:all -Werror ... && java org.kairos.elevation.KairosCollusionElevation` |
| **ISO C11** | `c11/kairos_collusion_elevation.c` | `cc -std=c11 -O2 -Wall -Wextra -Werror -fsanitize=address,undefined ...` |
| **C++20** | `cpp20/kairos_collusion_elevation.cpp` | `c++ -std=c++20 -O2 -Wall -Wextra -Werror -fsanitize=address,undefined ...` |
| **Go (`1.22+`)** | `go/elevation.go`, `go/elevation_test.go`, `go/cmd/emit/main.go` | `cd go && go vet ./... && go test -race -count=1 ./... && go run ./cmd/emit` |
| **Rust** | `rust/kairos_collusion_elevation.rs` | `rustc --test -D warnings ... && rustc -O -D warnings ...` |
| **Python 3** | `python/kairos_collusion_elevation.py`, `python/test_kairos_collusion_elevation.py` | `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s python -v` |

---

## Run Full 7-Language Verification Locally

```bash
bash scripts/verify_all.sh
# or
make verify
```

`scripts/verify_all.sh` runs MIT clean-room hygiene checks, compiles and tests all 7 languages into an ephemeral temp directory (leaving zero build artifacts in the repository), checks `npm pack --dry-run`, verifies `0`-byte `diff -u` across all 7 canonical JSON outputs, and validates all `42/42` fields and the SHA-256 digest against [`vectors/collusion_elevation_vectors.json`](vectors/collusion_elevation_vectors.json).

---

## Documentation

- [`WHITEPAPER.md`](WHITEPAPER.md) — Formal specification, Bidirectional BFS Depth-Decay Theorem, Shift-Wrap Immunity Proof, Containment Radius Bound, and saturation/decay dynamics.
- [`TESTS_AND_FINDINGS.md`](TESTS_AND_FINDINGS.md) — Detailed 6-scenario test matrix, compiler/sanitizer audit findings, and 7-language parity digest.
- [`SECURITY.md`](SECURITY.md) — Threat model, security-critical invariants, and private vulnerability reporting policy.
- [`LICENSE`](LICENSE) — MIT License.
