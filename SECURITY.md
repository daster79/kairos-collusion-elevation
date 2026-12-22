# Security Policy

## Supported Versions

| Release Line | Status | Security Fixes |
| --- | --- | --- |
| `1.x` (`kairos-collusion-elevation`) | Active | Supported |

## Threat Model & Security-Critical Invariants

`kairos-collusion-elevation` provides a deterministic in-memory graph algorithm for elevating audit probabilities across colluding subtrees and affiliation clusters. Any bypass of the following invariants is treated as a high- or critical-severity vulnerability:

1. **Bidirectional 3-Hop Reachability (`50% / 25% / 12.5%`)**: Any traversal flaw that drops ancestors, siblings (hop 2 via parent), uncles/nieces (hop 3), or descendants within `min(maxFlagDepth, 30)` hops.
2. **Strict Hop-4 Containment Boundary**: Any propagation leak that elevates peers at shortest-path distance `h > maxFlagDepth` (default `h >= 4`), which could be exploited to trigger network-wide false-positive audit storms.
3. **Shift-Wrap Immunity (`nextDepth >= 31 -> 0`)**: Any arithmetic path where `depth >= 31` wraps shift counts modulo 32 (`>> 32 == >> 0`) in JavaScript/Java, triggers signed/unsigned shift-width undefined behavior in C11/C++20, or panics/wraps in Rust/Go.
4. **Cycle-Safe Shortest-Path Determinism**: Any infinite loop on cyclic undirected graphs, duplicate visitation of the same node during a single elevation pass, or non-deterministic neighbor ordering causing cross-language state divergence.
5. **10,000 bps Saturation & Zero-Floor Decay**: Any integer overflow when accumulating repeated slashes (up to `INT32_MAX`), failure to cap `auditBoostBps` and `effectiveAuditRateBps` at `10,000 bps`, or underflow below `0 bps` during clean-audit decay.
6. **Identifier Hygiene**: Any acceptance of `|` delimiter characters, embedded NUL (`\0`) bytes, blank identifiers, self-loops, duplicate invite parents, or peer IDs exceeding `128` UTF-8 bytes.

## Integration Boundaries

Callers embedding `kairos-collusion-elevation` are responsible for:
- Persistent storage and consensus replication of graph topology and peer boost state.
- Binding peer identities to authenticated cryptographic keys and bounding maximum graph cardinality per deployment.
- Feeding `effectiveAuditRateBps` into an unpredictable, bias-resistant audit sampling function (e.g., VRF or post-commitment SHA-256 epoch entropy).

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for suspected security vulnerabilities.

1. Prepare a minimal reproduction (graph edges, origin peer, `initialBoostBps`, `maxFlagDepth`, and expected vs. actual elevation targets or cross-language diff).
2. Report privately via GitHub Private Vulnerability Reporting for this repository.
3. Maintainers aim to acknowledge reports within **72 hours**, confirm severity within **7 days**, and publish a coordinated fix verified across all 7 languages.
