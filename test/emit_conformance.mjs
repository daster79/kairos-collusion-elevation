// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Kairos Collusion Elevation Contributors

import {
  BPS_DENOMINATOR,
  DEFAULT_CLEAN_DECAY_BPS,
  DEFAULT_INITIAL_BOOST_BPS,
  DEFAULT_MAX_FLAG_DEPTH,
  MAX_PEER_ID_LEN,
  CollusionAuditGraph,
  computeHopBoostBps,
} from "../src/index.mjs";

function assert(cond, msg) {
  if (!cond) {
    throw new Error(`CONFORMANCE ASSERTION FAILED: ${msg}`);
  }
}

function assertThrows(fn, msg) {
  let threw = false;
  try {
    fn();
  } catch {
    threw = true;
  }
  if (!threw) {
    throw new Error(`EXPECTED EXCEPTION NOT THROWN: ${msg}`);
  }
}

function formatTargets(targets) {
  return targets.map((t) => `${t.peerId}:${t.depth}:${t.boostBps}`).join(",");
}

export function runCanonicalConformance() {
  // 1. 8-node bidirectional invitation chain (n0..n7)
  const chain = new CollusionAuditGraph({ maxFlagDepth: DEFAULT_MAX_FLAG_DEPTH });
  for (let i = 0; i < 7; i += 1) {
    chain.addInvite(`n${i}`, `n${i + 1}`);
  }
  const chainRes = chain.applyElevation("n3", DEFAULT_INITIAL_BOOST_BPS);
  const chainOrder = formatTargets(chainRes.targets);
  assert(chainRes.propagatedPeers === 6, "chain_propagated == 6");
  assert(chainOrder === "n2:1:1250,n4:1:1250,n1:2:625,n5:2:625,n0:3:312,n6:3:312", "chain_order");
  assert(chain.getBoostBps("n7") === 0, "hop-4 containment");

  // 2. Cartel subtree (ancestors, siblings, uncle, descendants, hop-4 cousin containment)
  const cartel = new CollusionAuditGraph({ maxFlagDepth: DEFAULT_MAX_FLAG_DEPTH });
  cartel.addInvite("root", "lt-a");
  cartel.addInvite("root", "lt-b");
  cartel.addInvite("lt-a", "leaf-a1");
  cartel.addInvite("lt-a", "leaf-a2");
  cartel.addInvite("lt-b", "leaf-b1");
  cartel.addInvite("leaf-a1", "sub-a1");
  cartel.addInvite("sub-a1", "deep-a1");
  cartel.addInvite("leaf-b1", "far-b1");
  const cartelRes = cartel.applyElevation("leaf-a1", DEFAULT_INITIAL_BOOST_BPS);
  const cartelOrder = formatTargets(cartelRes.targets);
  assert(cartelRes.propagatedPeers === 6, "cartel_propagated == 6");
  assert(cartel.getBoostBps("leaf-b1") === 0, "cousin hop-4 containment");

  // 3. Shift-wrap immunity on 37-node deep chain (d0..d36, maxFlagDepth=40, initialBoost=0x40000000)
  const deep = new CollusionAuditGraph({ maxFlagDepth: 40 });
  for (let i = 0; i < 36; i += 1) {
    deep.addInvite(`d${i}`, `d${i + 1}`);
  }
  const deepTargets = deep.computeBidirectionalElevation("d0", 0x40000000);
  assert(deepTargets.length === 30, "deep chain stops cleanly at depth 30");
  assert(deepTargets[29].depth === 30 && deepTargets[29].boostBps === 1, "depth 30 boost == 1");

  // 4. Cycle-safe general undirected graph (triangle + diamond + chord + hop-4 tail)
  const cycle = new CollusionAuditGraph({ maxFlagDepth: DEFAULT_MAX_FLAG_DEPTH });
  cycle.addEdge("c0", "c1");
  cycle.addEdge("c1", "c2");
  cycle.addEdge("c2", "c0");
  cycle.addEdge("c1", "c3");
  cycle.addEdge("c2", "c3");
  cycle.addEdge("c3", "c4");
  cycle.addEdge("c4", "c5");
  cycle.addEdge("c4", "c1");
  cycle.addEdge("c5", "c6");
  cycle.addEdge("c0", "c1"); // idempotent duplicate
  const cycleRes = cycle.applyElevation("c0", DEFAULT_INITIAL_BOOST_BPS);
  const cycleOrder = formatTargets(cycleRes.targets);
  assert(cycleRes.propagatedPeers === 5, "cycle_propagated == 5");
  assert(cycle.getBoostBps("c6") === 0, "cycle hop-4 containment");

  // 5. Saturation at 10,000 bps and clean audit decay (-250 bps) with 0 floor
  const sat = new CollusionAuditGraph({
    maxFlagDepth: DEFAULT_MAX_FLAG_DEPTH,
    baseAuditRateBps: 800,
    cleanDecayBps: DEFAULT_CLEAN_DECAY_BPS,
  });
  sat.addInvite("sat-origin", "sat-hop1");
  sat.addInvite("sat-hop1", "sat-hop2");
  for (let i = 0; i < 5; i += 1) {
    sat.applyElevation("sat-origin", DEFAULT_INITIAL_BOOST_BPS);
  }
  const satOriginBoostAfter5 = sat.getBoostBps("sat-origin");
  const satOriginRateAfter5 = sat.getAuditRateBps("sat-origin");
  const satHop1BoostAfter5 = sat.getBoostBps("sat-hop1");
  const satHop1RateAfter5 = sat.getAuditRateBps("sat-hop1");
  const satHop2BoostAfter5 = sat.getBoostBps("sat-hop2");
  assert(satOriginBoostAfter5 === BPS_DENOMINATOR, "origin saturates at 10,000 bps");

  const d1 = sat.recordCleanAudit("sat-origin");
  for (let i = 0; i < 3; i += 1) {
    sat.recordCleanAudit("sat-origin");
  }
  const satOriginBoostDecay4 = sat.getBoostBps("sat-origin");
  const satOriginRateDecay4 = sat.getAuditRateBps("sat-origin");

  for (let i = 0; i < 12; i += 1) {
    sat.recordCleanAudit("sat-hop2");
  }
  const satHop2BoostAfter12 = sat.getBoostBps("sat-hop2");
  const d13 = sat.recordCleanAudit("sat-hop2");
  assert(d13.auditBoostBpsAfter === 0 && d13.effectiveAuditRateBpsAfter === 800, "decay floor 0");

  // 6. Edge-case & guard checks
  assert(computeHopBoostBps(2_500, 0, 3) === 0, "depth 0 -> 0");
  assert(computeHopBoostBps(2_500, 4, 3) === 0, "depth 4 -> 0");
  assert(computeHopBoostBps(0, 1, 3) === 0, "zero boost -> 0");
  assert(computeHopBoostBps(-2_500, 1, 3) === 0, "negative boost -> 0");
  assert(computeHopBoostBps(1, 1, 3) === 0, "boost 1 hop 1 -> 0");
  assert(computeHopBoostBps(3, 1, 3) === 1 && computeHopBoostBps(3, 2, 3) === 0, "boost 3 stops at hop 1");
  const guards = new CollusionAuditGraph();
  assertThrows(() => guards.addInvite("self", "self"), "self-invite rejected");
  assertThrows(() => guards.addEdge("self", "self"), "self-edge rejected");
  guards.addInvite("p1", "c1");
  assertThrows(() => guards.addInvite("p2", "c1"), "duplicate parent rejected");
  assertThrows(() => guards.addPeer("bad|id"), "pipe rejected");
  assertThrows(() => guards.addPeer("bad\0id"), "NUL rejected");
  assertThrows(() => guards.addPeer("   "), "blank rejected");
  assertThrows(() => guards.addPeer("x".repeat(MAX_PEER_ID_LEN + 1)), "overlong rejected");
  guards.addPeer("😀".repeat(32)); // exactly 128 UTF-8 bytes
  assertThrows(() => guards.addPeer("😀".repeat(33)), "132 UTF-8 bytes rejected");
  assertThrows(() => guards.recordCleanAudit("unknown-peer"), "unknown peer decay rejected");
  assert(guards.computeBidirectionalElevation("isolated-peer", 2_500).length === 0, "isolated peer -> []");

  return {
    chain_propagated: chainRes.propagatedPeers,
    chain_order: chainOrder,
    chain_origin_boost: chainRes.originBoostBpsAfter,
    chain_origin_rate: chainRes.originAuditRateBpsAfter,
    chain_hop1_anc_boost: chain.getBoostBps("n2"),
    chain_hop1_desc_boost: chain.getBoostBps("n4"),
    chain_hop2_anc_boost: chain.getBoostBps("n1"),
    chain_hop2_desc_boost: chain.getBoostBps("n5"),
    chain_hop3_anc_boost: chain.getBoostBps("n0"),
    chain_hop3_desc_boost: chain.getBoostBps("n6"),
    chain_hop4_boost: chain.getBoostBps("n7"),
    chain_hop4_rate: chain.getAuditRateBps("n7"),
    cartel_propagated: cartelRes.propagatedPeers,
    cartel_order: cartelOrder,
    cartel_sibling_boost: cartel.getBoostBps("leaf-a2"),
    cartel_uncle_boost: cartel.getBoostBps("lt-b"),
    cartel_cousin_hop4_boost: cartel.getBoostBps("leaf-b1"),
    deep_targets_count: deepTargets.length,
    deep_first_boost: deepTargets[0].boostBps,
    deep_last_depth: deepTargets[deepTargets.length - 1].depth,
    deep_last_boost: deepTargets[deepTargets.length - 1].boostBps,
    deep_hop31_direct: computeHopBoostBps(0x40000000, 31, 40),
    deep_hop32_direct: computeHopBoostBps(0x40000000, 32, 40),
    deep_hop33_direct: computeHopBoostBps(0x40000000, 33, 40),
    deep_hop40_direct: computeHopBoostBps(0x40000000, 40, 40),
    cycle_propagated: cycleRes.propagatedPeers,
    cycle_order: cycleOrder,
    cycle_c4_boost: cycle.getBoostBps("c4"),
    cycle_c6_hop4_boost: cycle.getBoostBps("c6"),
    sat_origin_boost_after_5: satOriginBoostAfter5,
    sat_origin_rate_after_5: satOriginRateAfter5,
    sat_hop1_boost_after_5: satHop1BoostAfter5,
    sat_hop1_rate_after_5: satHop1RateAfter5,
    sat_hop2_boost_after_5: satHop2BoostAfter5,
    sat_origin_boost_decay1: d1.auditBoostBpsAfter,
    sat_origin_rate_decay1: d1.effectiveAuditRateBpsAfter,
    sat_origin_boost_decay4: satOriginBoostDecay4,
    sat_origin_rate_decay4: satOriginRateDecay4,
    sat_hop2_boost_after_12: satHop2BoostAfter12,
    sat_hop2_boost_after_13: d13.auditBoostBpsAfter,
    sat_hop2_rate_after_13: d13.effectiveAuditRateBpsAfter,
    guard_checks_ok: true,
  };
}

process.stdout.write(`${JSON.stringify(runCanonicalConformance())}\n`);
