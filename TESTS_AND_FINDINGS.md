# Tests & Findings — `kairos-collusion-elevation` v1.0.0

**License:** MIT (`SPDX-License-Identifier: MIT`)  
**Canonical Golden Vectors:** [`vectors/collusion_elevation_vectors.json`](vectors/collusion_elevation_vectors.json)  
**Canonical JSON Digest (SHA-256):** `9c2608924c2788cade094db2badcda495902ecacc39fe6932c417a01531ae84b` (`1,250` bytes, `42` fields)

---

## 1. Conformance Scenario Matrix (6 Scenarios, 42 Verified Fields)

All 7 language implementations execute the exact same 6 scenarios and emit a single deterministic 42-field JSON record:

| # | Scenario | Topology & Input | Verified Key Outcomes |
| --- | --- | --- | --- |
| 1 | **8-Node Bidirectional Chain** | `n0 -> n1 -> n2 -> n3 -> n4 -> n5 -> n6 -> n7`, `maxFlagDepth = 3`, slash `n3` (`+2,500 bps`) | `propagated = 6`; exact order `n2:1:1250,n4:1:1250,n1:2:625,n5:2:625,n0:3:312,n6:3:312`; `n3` boost `2500` (`rate = 3300`); `n7` boost `0` (`rate = 800`, strict hop-4 containment). |
| 2 | **Cartel Subtree Reach** | `root -> {lt-a, lt-b}`, `lt-a -> {leaf-a1, leaf-a2}`, `lt-b -> leaf-b1 -> far-b1`, `leaf-a1 -> sub-a1 -> deep-a1`, slash `leaf-a1` (`+2,500 bps`) | `propagated = 6`; exact order `lt-a:1:1250,sub-a1:1:1250,root:2:625,leaf-a2:2:625,deep-a1:2:625,lt-b:3:312`; sibling `leaf-a2 = +625`, uncle `lt-b = +312`, hop-4 cousin `leaf-b1 = 0`. |
| 3 | **Shift-Wrap Immunity (`depth >= 31 -> 0`)** | 37-node chain `d0..d36`, `maxFlagDepth = 40`, `initialBoostBps = 0x40000000` (`1,073,741,824`) | `30` targets emitted; `d1 = 536870912`, `d30` at depth `30` has boost `1`; BFS halts cleanly at depth `30`; direct `computeHopBoostBps(0x40000000, d, 40) == 0` for `d in {31, 32, 33, 40}`. |
| 4 | **Cycle-Safe Undirected Graph** | Triangle (`c0-c1-c2-c0`), diamond (`c1-c3-c2`), chord (`c4-c1`), tail (`c3-c4-c5-c6`), duplicate edge `c0-c1`, slash `c0` (`+2,500 bps`) | `propagated = 5`; exact order `c1:1:1250,c2:1:1250,c3:2:625,c4:2:625,c5:3:312`; chord places `c4` at shortest-path depth `2` (`+625`, not `+312`); `c6` contained at `0`; zero infinite loops or duplicate visits. |
| 5 | **Saturation (`10,000 bps`) & Clean Decay (`-250 bps`)** | `sat-origin -> sat-hop1 -> sat-hop2` (`baseRate = 800`, `cleanDecay = 250`), 5x slashes of `2,500 bps` on `sat-origin`, followed by clean audits | After 5 slashes: origin boost `10000` (saturated), rate `10000`; hop1 boost `6250` (rate `7050`); hop2 boost `3125`. Decay on origin: 1st clean -> boost `9750` (rate stays `10000`); 4th clean -> boost `9000` (`rate = 9800`). Decay on hop2: 12th clean -> `125`, 13th clean -> `0` (`rate = 800`, zero-floor clamped). |
| 6 | **Boundary & Identifier Hygiene Guards** | Depth `0` / `4`, boost `0` / `-2500` / `1` / `3`, self-invite, self-edge, duplicate parent, `|`, `\0`, blank, `129` ASCII bytes, `32` vs `33` 4-byte UTF-8 emojis (`128` vs `132` bytes), unknown peer decay, isolated origin | All invalid mutations rejected atomically; `128`-byte UTF-8 accepted; `132`-byte UTF-8 rejected; isolated valid origin returns `[]`; `guard_checks_ok = true`. |

---

## 2. Key Engineering & Security Findings

### Finding 1 — Cross-Language Shift-Wrap Divergence (`>> 32`)
When an operator configures `maxFlagDepth > 30` (e.g., `40` for stress testing or specialized deep lineage graphs), naive bit-shifting `initialBoostBps >> nextDepth` exhibits four conflicting behaviors across mainstream languages:
- **Java 21 & JavaScript/TypeScript**: Silently mask shift counts modulo 32 (`32 & 31 == 0`), causing the boost to **jump back to 100%** at depth 32 and re-trigger propagation down the entire graph.
- **ISO C11 & C++20**: Invoke Undefined Behavior (`UBSan` runtime error: `shift exponent 32 is too large for 32-bit type`).
- **Rust**: Panics in debug/test builds (`attempt to shift right with overflow`) and wraps modulo 32 in release builds.
- **Python 3**: Arbitrary-precision right shift returns `0`, silently diverging from wrapped languages.

**Resolution**: Unconditionally guarding `depth < 1 || depth > maxFlagDepth || depth >= 31 -> 0` (and using unsigned shifts `(uint32_t)boost >> (uint32_t)depth` in C/C++/Go/Rust and `Math.floor(b / (2 ** depth))` in JS) produces mathematically exact, UB-free, panic-free, byte-for-byte identical output across all 7 languages.

### Finding 2 — Deterministic Neighbor Ordering Across Languages
Storing adjacency lists in hash sets (`HashSet`, Go `map[string]struct{}`) yields non-deterministic BFS target ordering within a depth layer across runs and across languages. Enforcing an ordered neighbor sequence `[parent?, ...children (insertion order), ...undirected (insertion order)]` with duplicate suppression guarantees 100% reproducible target ordering (`chain_order`, `cartel_order`, `cycle_order`) in all 7 runtimes.

### Finding 3 — Embedded NUL & Multi-Byte UTF-8 Length Parity
C strings terminate at the first `\0` byte, while JavaScript/Java strings measure UTF-16 code units rather than UTF-8 bytes.
- C11 validates explicit `(const char *ptr, size_t len)` slices (`kce_clean_id_n`) to detect embedded NUL bytes and enforces `<= 128` raw UTF-8 bytes.
- JavaScript (`TextEncoder`), Java (`StandardCharsets.UTF_8`), Python (`encode("utf-8")`), Go (`len(s)`), Rust (`str::len()`), and C++20 (`std::string_view::size()`) all enforce the exact `128`-byte UTF-8 ceiling and reject embedded `\0` and `|`, verified identically with `32x` (`128` bytes, accepted) vs `33x` (`132` bytes, rejected) 4-byte UTF-8 emoji identifiers.

### Finding 4 — Memory Safety & Strict Compiler Hygiene
Every compiled language passes maximum warning and sanitizer gates with zero warnings and zero leaked bytes:

| Language | Compiler / Runtime Verification Gate | Status |
| --- | --- | --- |
| **JavaScript / TypeScript** | `node --test test/*.test.mjs`, `npm pack --dry-run`, Linux CI `tsc --strict --noEmit` + `node check.ts` | PASS |
| **Java 21** | `javac --release 21 -Xlint:all -Werror` (zero external JARs) | PASS |
| **ISO C11** | `cc -std=c11 -O2 -Wall -Wextra -Werror -fsanitize=address,undefined` (all heap allocations freed for Linux LSan) | PASS |
| **C++20** | `c++ -std=c++20 -O2 -Wall -Wextra -Werror -fsanitize=address,undefined` | PASS |
| **Go** | `go vet ./...` + `go test -race -count=1 ./...` + `go run ./cmd/emit` | PASS |
| **Rust** | `rustc --test -D warnings` + `rustc -O -D warnings` (zero crates) | PASS |
| **Python 3** | `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s python -v` (stdlib only) | PASS |

---

## 3. Reproducing Verification

```bash
bash scripts/verify_all.sh
```

Expected final verification lines:
```text
  [OK] js.json == java21.json (diff -u: 0 bytes)
  [OK] js.json == c11.json (diff -u: 0 bytes)
  [OK] js.json == cpp20.json (diff -u: 0 bytes)
  [OK] js.json == go.json (diff -u: 0 bytes)
  [OK] js.json == rust.json (diff -u: 0 bytes)
  [OK] js.json == py.json (diff -u: 0 bytes)
  [OK] Canonical JSON matches vectors/collusion_elevation_vectors.json (42/42 exact fields)
  [OK] Canonical JSON SHA-256: 9c2608924c2788cade094db2badcda495902ecacc39fe6932c417a01531ae84b (1250 bytes)

KAIROS_COLLUSION_ELEVATION_VERIFY_ALL=PASS (7/7 Languages: JS/TS-ESM + Java 21 + C11 + C++20 + Go + Rust + Python 3 100% byte-for-byte parity)
```
