// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Kairos Collusion Elevation Contributors

import test from "node:test";
import assert from "node:assert/strict";
import {
  BPS_DENOMINATOR,
  DEFAULT_BASE_AUDIT_RATE_BPS,
  DEFAULT_CLEAN_DECAY_BPS,
  DEFAULT_INITIAL_BOOST_BPS,
  DEFAULT_MAX_FLAG_DEPTH,
  MAX_PEER_ID_LEN,
  CollusionAuditGraph,
  computeHopBoostBps,
} from "../src/index.mjs";

test("8-node bidirectional chain (n0..n7): 50% / 25% / 12.5% decay & strict hop-4 containment", () => {
  const g = new CollusionAuditGraph();
  for (let i = 0; i < 7; i += 1) {
    g.addInvite(`n${i}`, `n${i + 1}`);
  }

  const res = g.applyElevation("n3", DEFAULT_INITIAL_BOOST_BPS);
  assert.equal(res.originId, "n3");
  assert.equal(res.originBoostBpsAfter, 2_500);
  assert.equal(res.originAuditRateBpsAfter, 3_300);
  assert.equal(res.propagatedPeers, 6);
  assert.deepEqual(res.targets, [
    { peerId: "n2", depth: 1, boostBps: 1_250 },
    { peerId: "n4", depth: 1, boostBps: 1_250 },
    { peerId: "n1", depth: 2, boostBps: 625 },
    { peerId: "n5", depth: 2, boostBps: 625 },
    { peerId: "n0", depth: 3, boostBps: 312 },
    { peerId: "n6", depth: 3, boostBps: 312 },
  ]);

  assert.equal(g.getBoostBps("n2"), 1_250);
  assert.equal(g.getBoostBps("n4"), 1_250);
  assert.equal(g.getBoostBps("n1"), 625);
  assert.equal(g.getBoostBps("n5"), 625);
  assert.equal(g.getBoostBps("n0"), 312);
  assert.equal(g.getBoostBps("n6"), 312);
  assert.equal(g.getBoostBps("n7"), 0);
  assert.equal(g.getAuditRateBps("n7"), DEFAULT_BASE_AUDIT_RATE_BPS);
});

test("cartel subtree: ancestors, siblings, uncle (hop 3), descendants & hop-4 cousin containment", () => {
  const g = new CollusionAuditGraph();
  g.addInvite("root", "lt-a");
  g.addInvite("root", "lt-b");
  g.addInvite("lt-a", "leaf-a1");
  g.addInvite("lt-a", "leaf-a2");
  g.addInvite("lt-b", "leaf-b1");
  g.addInvite("leaf-a1", "sub-a1");
  g.addInvite("sub-a1", "deep-a1");
  g.addInvite("leaf-b1", "far-b1");

  const res = g.applyElevation("leaf-a1", 2_500);
  assert.equal(res.propagatedPeers, 6);
  assert.deepEqual(
    res.targets.map((t) => `${t.peerId}:${t.depth}:${t.boostBps}`),
    [
      "lt-a:1:1250",
      "sub-a1:1:1250",
      "root:2:625",
      "leaf-a2:2:625",
      "deep-a1:2:625",
      "lt-b:3:312",
    ],
  );
  assert.equal(g.getBoostBps("leaf-a2"), 625);
  assert.equal(g.getBoostBps("lt-b"), 312);
  assert.equal(g.getBoostBps("leaf-b1"), 0);
  assert.equal(g.getBoostBps("far-b1"), 0);
});

test("shift-wrap immunity: maxFlagDepth=40, initialBoost=0x40000000 halts cleanly at depth 30", () => {
  const deep = new CollusionAuditGraph({ maxFlagDepth: 40 });
  for (let i = 0; i < 36; i += 1) {
    deep.addInvite(`d${i}`, `d${i + 1}`);
  }
  const targets = deep.computeBidirectionalElevation("d0", 0x40000000);
  assert.equal(targets.length, 30);
  assert.equal(targets[0].peerId, "d1");
  assert.equal(targets[0].depth, 1);
  assert.equal(targets[0].boostBps, 0x20000000);
  assert.equal(targets[29].peerId, "d30");
  assert.equal(targets[29].depth, 30);
  assert.equal(targets[29].boostBps, 1);

  assert.equal(computeHopBoostBps(0x40000000, 30, 40), 1);
  assert.equal(computeHopBoostBps(0x40000000, 31, 40), 0);
  assert.equal(computeHopBoostBps(0x40000000, 32, 40), 0);
  assert.equal(computeHopBoostBps(0x40000000, 33, 40), 0);
  assert.equal(computeHopBoostBps(0x40000000, 40, 40), 0);
});

test("cycle-safe BFS on general undirected graph with triangle, diamond, chord & hop-4 tail", () => {
  const g = new CollusionAuditGraph({ maxFlagDepth: DEFAULT_MAX_FLAG_DEPTH });
  g.addEdge("c0", "c1");
  g.addEdge("c1", "c2");
  g.addEdge("c2", "c0"); // triangle
  g.addEdge("c1", "c3");
  g.addEdge("c2", "c3"); // diamond
  g.addEdge("c3", "c4");
  g.addEdge("c4", "c5");
  g.addEdge("c4", "c1"); // chord creating shortest path c0->c1->c4 (depth 2)
  g.addEdge("c5", "c6"); // hop 4
  // Duplicate edge must remain idempotent
  g.addEdge("c0", "c1");
  g.addEdge("c1", "c0");

  const res = g.applyElevation("c0", 2_500);
  assert.equal(res.propagatedPeers, 5);
  assert.deepEqual(
    res.targets.map((t) => `${t.peerId}:${t.depth}:${t.boostBps}`),
    ["c1:1:1250", "c2:1:1250", "c3:2:625", "c4:2:625", "c5:3:312"],
  );
  assert.equal(g.getBoostBps("c4"), 625);
  assert.equal(g.getBoostBps("c6"), 0);
});

test("applyElevation saturation at 10,000 bps and clean audit decay (-250 bps) with 0 floor", () => {
  const g = new CollusionAuditGraph({
    maxFlagDepth: 3,
    baseAuditRateBps: 800,
    cleanDecayBps: DEFAULT_CLEAN_DECAY_BPS,
  });
  g.addInvite("sat-origin", "sat-hop1");
  g.addInvite("sat-hop1", "sat-hop2");

  for (let i = 0; i < 5; i += 1) {
    g.applyElevation("sat-origin", 2_500);
  }
  assert.equal(g.getBoostBps("sat-origin"), BPS_DENOMINATOR);
  assert.equal(g.getAuditRateBps("sat-origin"), BPS_DENOMINATOR);
  assert.equal(g.getBoostBps("sat-hop1"), 6_250);
  assert.equal(g.getAuditRateBps("sat-hop1"), 7_050);
  assert.equal(g.getBoostBps("sat-hop2"), 3_125);

  const d1 = g.recordCleanAudit("sat-origin");
  assert.equal(d1.auditBoostBpsAfter, 9_750);
  assert.equal(d1.effectiveAuditRateBpsAfter, BPS_DENOMINATOR);
  for (let i = 0; i < 3; i += 1) {
    g.recordCleanAudit("sat-origin");
  }
  assert.equal(g.getBoostBps("sat-origin"), 9_000);
  assert.equal(g.getAuditRateBps("sat-origin"), 9_800);

  for (let i = 0; i < 12; i += 1) {
    g.recordCleanAudit("sat-hop2");
  }
  assert.equal(g.getBoostBps("sat-hop2"), 125);
  const d13 = g.recordCleanAudit("sat-hop2");
  assert.equal(d13.decayAppliedBps, 125);
  assert.equal(d13.auditBoostBpsAfter, 0);
  assert.equal(d13.effectiveAuditRateBpsAfter, 800);
});

test("input validation, delimiter/NUL/UTF-8 byte cap, null options & sub-threshold halving", () => {
  const g = new CollusionAuditGraph(null);
  assert.equal(g.maxFlagDepth, DEFAULT_MAX_FLAG_DEPTH);
  assert.equal(g.defaultInitialBoostBps, DEFAULT_INITIAL_BOOST_BPS);
  assert.equal(g.cleanDecayBps, DEFAULT_CLEAN_DECAY_BPS);

  assert.equal(computeHopBoostBps(2_500, 0), 0);
  assert.equal(computeHopBoostBps(2_500, 4), 0);
  assert.equal(computeHopBoostBps(0, 1), 0);
  assert.equal(computeHopBoostBps(-2_500, 1), 0);
  assert.equal(computeHopBoostBps(1, 1), 0);
  assert.equal(computeHopBoostBps(3, 1), 1);
  assert.equal(computeHopBoostBps(3, 2), 0);
  assert.equal(computeHopBoostBps(Number.NaN, 1), 0);

  assert.throws(() => g.addInvite("self", "self"), /invite itself/);
  assert.throws(() => g.addEdge("self", "self"), /self-loop/);
  g.addInvite("p1", "c1");
  assert.throws(() => g.addInvite("p2", "c1"), /invite parent already exists/);
  assert.throws(() => g.addPeer("bad|peer"), /delimiter/);
  assert.throws(() => g.addPeer("bad\0peer"), /NUL/);
  assert.throws(() => g.addPeer("   "), /empty/);
  assert.throws(() => g.addPeer("x".repeat(MAX_PEER_ID_LEN + 1)), /exceeds 128/);
  assert.doesNotThrow(() => g.addPeer("😀".repeat(32))); // 128 UTF-8 bytes
  assert.throws(() => g.addPeer("😀".repeat(33)), /exceeds 128/); // 132 UTF-8 bytes
  assert.throws(() => g.recordCleanAudit("missing-peer"), /unknown peer/);
  assert.throws(() => g.applyElevation("p1", -1), /non-negative/);
  assert.deepEqual(g.computeBidirectionalElevation("unknown-peer", 2_500), []);
});
