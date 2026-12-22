// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Kairos Collusion Elevation Contributors

package main

import (
	"fmt"
	"os"
	"strings"

	"github.com/daster79/kairos-collusion-elevation/go"
)

func must(cond bool, msg string) {
	if !cond {
		fmt.Fprintf(os.Stderr, "CONFORMANCE ASSERTION FAILED: %s\n", msg)
		os.Exit(1)
	}
}

func mustOK(err error, msg string) {
	if err != nil {
		fmt.Fprintf(os.Stderr, "CONFORMANCE ERROR (%s): %v\n", msg, err)
		os.Exit(1)
	}
}

func main() {
	// 1. 8-node bidirectional invitation chain (n0..n7)
	chain := elevation.NewCollusionAuditGraph()
	for i := 0; i < 7; i++ {
		mustOK(chain.AddInvite(fmt.Sprintf("n%d", i), fmt.Sprintf("n%d", i+1)), "chain invite")
	}
	chainRes, err := chain.ApplyElevation("n3", elevation.DefaultInitialBoostBps)
	mustOK(err, "chain apply")
	chainOrder := elevation.FormatTargets(chainRes.Targets)
	must(chainRes.PropagatedPeers == 6, "chain_propagated == 6")
	must(chainOrder == "n2:1:1250,n4:1:1250,n1:2:625,n5:2:625,n0:3:312,n6:3:312", "chain_order")
	n7Boost, _ := chain.GetBoostBps("n7")
	must(n7Boost == 0, "hop-4 containment")

	// 2. Cartel subtree
	cartel := elevation.NewCollusionAuditGraph()
	mustOK(cartel.AddInvite("root", "lt-a"), "cartel 1")
	mustOK(cartel.AddInvite("root", "lt-b"), "cartel 2")
	mustOK(cartel.AddInvite("lt-a", "leaf-a1"), "cartel 3")
	mustOK(cartel.AddInvite("lt-a", "leaf-a2"), "cartel 4")
	mustOK(cartel.AddInvite("lt-b", "leaf-b1"), "cartel 5")
	mustOK(cartel.AddInvite("leaf-a1", "sub-a1"), "cartel 6")
	mustOK(cartel.AddInvite("sub-a1", "deep-a1"), "cartel 7")
	mustOK(cartel.AddInvite("leaf-b1", "far-b1"), "cartel 8")
	cartelRes, err := cartel.ApplyElevation("leaf-a1", elevation.DefaultInitialBoostBps)
	mustOK(err, "cartel apply")
	cartelOrder := elevation.FormatTargets(cartelRes.Targets)
	must(cartelRes.PropagatedPeers == 6, "cartel_propagated == 6")
	leafB1Boost, _ := cartel.GetBoostBps("leaf-b1")
	must(leafB1Boost == 0, "cousin hop-4 containment")

	// 3. Shift-wrap immunity on 37-node deep chain (d0..d36, maxFlagDepth=40, initialBoost=0x40000000)
	deep, err := elevation.NewCollusionAuditGraphWithOptions(elevation.Options{MaxFlagDepth: 40})
	mustOK(err, "deep init")
	for i := 0; i < 36; i++ {
		mustOK(deep.AddInvite(fmt.Sprintf("d%d", i), fmt.Sprintf("d%d", i+1)), "deep invite")
	}
	deepTargets, err := deep.ComputeBidirectionalElevation("d0", 0x40000000)
	mustOK(err, "deep bfs")
	must(len(deepTargets) == 30, "deep chain stops cleanly at depth 30")
	must(deepTargets[29].Depth == 30 && deepTargets[29].BoostBps == 1, "depth 30 boost == 1")

	// 4. Cycle-safe general undirected graph
	cycle := elevation.NewCollusionAuditGraph()
	for _, e := range [][2]string{
		{"c0", "c1"}, {"c1", "c2"}, {"c2", "c0"},
		{"c1", "c3"}, {"c2", "c3"}, {"c3", "c4"},
		{"c4", "c5"}, {"c4", "c1"}, {"c5", "c6"}, {"c0", "c1"},
	} {
		mustOK(cycle.AddEdge(e[0], e[1]), "cycle edge")
	}
	cycleRes, err := cycle.ApplyElevation("c0", elevation.DefaultInitialBoostBps)
	mustOK(err, "cycle apply")
	cycleOrder := elevation.FormatTargets(cycleRes.Targets)
	must(cycleRes.PropagatedPeers == 5, "cycle_propagated == 5")
	c6Boost, _ := cycle.GetBoostBps("c6")
	must(c6Boost == 0, "cycle hop-4 containment")

	// 5. Saturation at 10,000 bps and clean audit decay (-250 bps) with 0 floor
	sat, err := elevation.NewCollusionAuditGraphWithOptions(elevation.Options{
		MaxFlagDepth:           elevation.DefaultMaxFlagDepth,
		DefaultInitialBoostBps: elevation.DefaultInitialBoostBps,
		CleanDecayBps:          elevation.DefaultCleanDecayBps,
		BaseAuditRateBps:       800,
		HasBaseAuditRateBps:    true,
	})
	mustOK(err, "sat init")
	mustOK(sat.AddInvite("sat-origin", "sat-hop1"), "sat 1")
	mustOK(sat.AddInvite("sat-hop1", "sat-hop2"), "sat 2")
	for i := 0; i < 5; i++ {
		_, err = sat.ApplyElevation("sat-origin", elevation.DefaultInitialBoostBps)
		mustOK(err, "sat slash")
	}
	satOriginBoost5, _ := sat.GetBoostBps("sat-origin")
	satOriginRate5, _ := sat.GetAuditRateBps("sat-origin")
	satHop1Boost5, _ := sat.GetBoostBps("sat-hop1")
	satHop1Rate5, _ := sat.GetAuditRateBps("sat-hop1")
	satHop2Boost5, _ := sat.GetBoostBps("sat-hop2")
	must(satOriginBoost5 == elevation.BpsDenominator, "origin saturates at 10,000 bps")

	d1, err := sat.RecordCleanAudit("sat-origin", sat.CleanDecayBps())
	mustOK(err, "decay 1")
	for i := 0; i < 3; i++ {
		_, err = sat.RecordCleanAudit("sat-origin", sat.CleanDecayBps())
		mustOK(err, "decay loop")
	}
	satOriginBoostD4, _ := sat.GetBoostBps("sat-origin")
	satOriginRateD4, _ := sat.GetAuditRateBps("sat-origin")

	for i := 0; i < 12; i++ {
		_, err = sat.RecordCleanAudit("sat-hop2", sat.CleanDecayBps())
		mustOK(err, "hop2 decay")
	}
	satHop2Boost12, _ := sat.GetBoostBps("sat-hop2")
	d13, err := sat.RecordCleanAudit("sat-hop2", sat.CleanDecayBps())
	mustOK(err, "hop2 decay 13")
	must(d13.AuditBoostBpsAfter == 0 && d13.EffectiveAuditRateBpsAfter == 800, "decay floor 0")

	// 6. Edge-case & guard checks
	must(elevation.ComputeHopBoostBps(2500, 0, 3) == 0, "depth 0 -> 0")
	must(elevation.ComputeHopBoostBps(2500, 4, 3) == 0, "depth 4 -> 0")
	must(elevation.ComputeHopBoostBps(0, 1, 3) == 0, "zero boost -> 0")
	must(elevation.ComputeHopBoostBps(-2500, 1, 3) == 0, "negative boost -> 0")
	must(elevation.ComputeHopBoostBps(1, 1, 3) == 0, "boost 1 hop 1 -> 0")
	must(elevation.ComputeHopBoostBps(3, 1, 3) == 1 && elevation.ComputeHopBoostBps(3, 2, 3) == 0, "boost 3")
	guards := elevation.NewCollusionAuditGraph()
	must(guards.AddInvite("self", "self") != nil, "self-invite rejected")
	must(guards.AddEdge("self", "self") != nil, "self-edge rejected")
	mustOK(guards.AddInvite("p1", "c1"), "valid invite")
	must(guards.AddInvite("p2", "c1") != nil, "duplicate parent rejected")
	_, err = guards.AddPeer("bad|id", nil)
	must(err != nil, "pipe rejected")
	_, err = guards.AddPeer("bad\x00id", nil)
	must(err != nil, "NUL rejected")
	_, err = guards.AddPeer("   ", nil)
	must(err != nil, "blank rejected")
	_, err = guards.AddPeer(strings.Repeat("x", elevation.MaxPeerIDLen+1), nil)
	must(err != nil, "overlong rejected")
	_, err = guards.AddPeer(strings.Repeat("😀", 32), nil)
	mustOK(err, "128 UTF-8 bytes accepted")
	_, err = guards.AddPeer(strings.Repeat("😀", 33), nil)
	must(err != nil, "132 UTF-8 bytes rejected")
	_, err = guards.RecordCleanAudit("unknown-peer", guards.CleanDecayBps())
	must(err != nil, "unknown peer decay rejected")
	iso, err := guards.ComputeBidirectionalElevation("isolated-peer", 2500)
	mustOK(err, "isolated ok")
	must(len(iso) == 0, "isolated peer -> []")

	n2Boost, _ := chain.GetBoostBps("n2")
	n4Boost, _ := chain.GetBoostBps("n4")
	n1Boost, _ := chain.GetBoostBps("n1")
	n5Boost, _ := chain.GetBoostBps("n5")
	n0Boost, _ := chain.GetBoostBps("n0")
	n6Boost, _ := chain.GetBoostBps("n6")
	n7Rate, _ := chain.GetAuditRateBps("n7")
	leafA2Boost, _ := cartel.GetBoostBps("leaf-a2")
	ltBBoost, _ := cartel.GetBoostBps("lt-b")
	c4Boost, _ := cycle.GetBoostBps("c4")

	fmt.Printf(
		"{\"chain_propagated\":%d,\"chain_order\":\"%s\",\"chain_origin_boost\":%d,\"chain_origin_rate\":%d,"+
			"\"chain_hop1_anc_boost\":%d,\"chain_hop1_desc_boost\":%d,\"chain_hop2_anc_boost\":%d,"+
			"\"chain_hop2_desc_boost\":%d,\"chain_hop3_anc_boost\":%d,\"chain_hop3_desc_boost\":%d,"+
			"\"chain_hop4_boost\":%d,\"chain_hop4_rate\":%d,\"cartel_propagated\":%d,"+
			"\"cartel_order\":\"%s\",\"cartel_sibling_boost\":%d,\"cartel_uncle_boost\":%d,"+
			"\"cartel_cousin_hop4_boost\":%d,\"deep_targets_count\":%d,\"deep_first_boost\":%d,"+
			"\"deep_last_depth\":%d,\"deep_last_boost\":%d,\"deep_hop31_direct\":%d,"+
			"\"deep_hop32_direct\":%d,\"deep_hop33_direct\":%d,\"deep_hop40_direct\":%d,"+
			"\"cycle_propagated\":%d,\"cycle_order\":\"%s\",\"cycle_c4_boost\":%d,"+
			"\"cycle_c6_hop4_boost\":%d,\"sat_origin_boost_after_5\":%d,\"sat_origin_rate_after_5\":%d,"+
			"\"sat_hop1_boost_after_5\":%d,\"sat_hop1_rate_after_5\":%d,\"sat_hop2_boost_after_5\":%d,"+
			"\"sat_origin_boost_decay1\":%d,\"sat_origin_rate_decay1\":%d,\"sat_origin_boost_decay4\":%d,"+
			"\"sat_origin_rate_decay4\":%d,\"sat_hop2_boost_after_12\":%d,\"sat_hop2_boost_after_13\":%d,"+
			"\"sat_hop2_rate_after_13\":%d,\"guard_checks_ok\":true}\n",
		chainRes.PropagatedPeers,
		chainOrder,
		chainRes.OriginBoostBpsAfter,
		chainRes.OriginAuditRateBpsAfter,
		n2Boost,
		n4Boost,
		n1Boost,
		n5Boost,
		n0Boost,
		n6Boost,
		n7Boost,
		n7Rate,
		cartelRes.PropagatedPeers,
		cartelOrder,
		leafA2Boost,
		ltBBoost,
		leafB1Boost,
		len(deepTargets),
		deepTargets[0].BoostBps,
		deepTargets[len(deepTargets)-1].Depth,
		deepTargets[len(deepTargets)-1].BoostBps,
		elevation.ComputeHopBoostBps(0x40000000, 31, 40),
		elevation.ComputeHopBoostBps(0x40000000, 32, 40),
		elevation.ComputeHopBoostBps(0x40000000, 33, 40),
		elevation.ComputeHopBoostBps(0x40000000, 40, 40),
		cycleRes.PropagatedPeers,
		cycleOrder,
		c4Boost,
		c6Boost,
		satOriginBoost5,
		satOriginRate5,
		satHop1Boost5,
		satHop1Rate5,
		satHop2Boost5,
		d1.AuditBoostBpsAfter,
		d1.EffectiveAuditRateBpsAfter,
		satOriginBoostD4,
		satOriginRateD4,
		satHop2Boost12,
		d13.AuditBoostBpsAfter,
		d13.EffectiveAuditRateBpsAfter,
	)
}
