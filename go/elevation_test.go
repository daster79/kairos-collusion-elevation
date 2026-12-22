// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Kairos Collusion Elevation Contributors

package elevation

import (
	"fmt"
	"strings"
	"testing"
)

func TestEightNodeBidirectionalChain(t *testing.T) {
	g := NewCollusionAuditGraph()
	for i := 0; i < 7; i++ {
		if err := g.AddInvite(fmt.Sprintf("n%d", i), fmt.Sprintf("n%d", i+1)); err != nil {
			t.Fatalf("AddInvite failed: %v", err)
		}
	}
	res, err := g.ApplyElevation("n3", DefaultInitialBoostBps)
	if err != nil {
		t.Fatalf("ApplyElevation failed: %v", err)
	}
	if res.PropagatedPeers != 6 {
		t.Fatalf("expected 6 propagated peers, got %d", res.PropagatedPeers)
	}
	wantOrder := "n2:1:1250,n4:1:1250,n1:2:625,n5:2:625,n0:3:312,n6:3:312"
	if got := FormatTargets(res.Targets); got != wantOrder {
		t.Fatalf("order mismatch: got %q want %q", got, wantOrder)
	}
	if b, _ := g.GetBoostBps("n7"); b != 0 {
		t.Fatalf("expected hop-4 n7 boost 0, got %d", b)
	}
}

func TestShiftWrapImmunityDeepChain(t *testing.T) {
	deep, err := NewCollusionAuditGraphWithOptions(Options{MaxFlagDepth: 40})
	if err != nil {
		t.Fatalf("init failed: %v", err)
	}
	for i := 0; i < 36; i++ {
		if err := deep.AddInvite(fmt.Sprintf("d%d", i), fmt.Sprintf("d%d", i+1)); err != nil {
			t.Fatalf("AddInvite failed: %v", err)
		}
	}
	targets, err := deep.ComputeBidirectionalElevation("d0", 0x40000000)
	if err != nil {
		t.Fatalf("BFS failed: %v", err)
	}
	if len(targets) != 30 {
		t.Fatalf("expected 30 targets, got %d", len(targets))
	}
	last := targets[len(targets)-1]
	if last.Depth != 30 || last.BoostBps != 1 {
		t.Fatalf("expected depth=30 boost=1, got depth=%d boost=%d", last.Depth, last.BoostBps)
	}
	for _, d := range []int{31, 32, 33, 40} {
		if got := ComputeHopBoostBps(0x40000000, d, 40); got != 0 {
			t.Fatalf("expected 0 at depth %d, got %d", d, got)
		}
	}
}

func TestCycleSafeUndirectedGraphAndSaturationDecay(t *testing.T) {
	cycle := NewCollusionAuditGraph()
	edges := [][2]string{
		{"c0", "c1"}, {"c1", "c2"}, {"c2", "c0"},
		{"c1", "c3"}, {"c2", "c3"}, {"c3", "c4"},
		{"c4", "c5"}, {"c4", "c1"}, {"c5", "c6"}, {"c0", "c1"},
	}
	for _, e := range edges {
		if err := cycle.AddEdge(e[0], e[1]); err != nil {
			t.Fatalf("AddEdge(%v) failed: %v", e, err)
		}
	}
	res, err := cycle.ApplyElevation("c0", DefaultInitialBoostBps)
	if err != nil {
		t.Fatalf("ApplyElevation failed: %v", err)
	}
	if got, want := FormatTargets(res.Targets), "c1:1:1250,c2:1:1250,c3:2:625,c4:2:625,c5:3:312"; got != want {
		t.Fatalf("cycle order mismatch: got %q want %q", got, want)
	}
	if b, _ := cycle.GetBoostBps("c6"); b != 0 {
		t.Fatalf("expected c6 boost 0, got %d", b)
	}

	sat := NewCollusionAuditGraph()
	_ = sat.AddInvite("sat-origin", "sat-hop1")
	_ = sat.AddInvite("sat-hop1", "sat-hop2")
	for i := 0; i < 5; i++ {
		if _, err := sat.ApplyElevation("sat-origin", DefaultInitialBoostBps); err != nil {
			t.Fatalf("sat slash %d failed: %v", i, err)
		}
	}
	if b, _ := sat.GetBoostBps("sat-origin"); b != BpsDenominator {
		t.Fatalf("expected saturated 10000, got %d", b)
	}
	for i := 0; i < 13; i++ {
		if _, err := sat.RecordCleanAudit("sat-hop2", sat.CleanDecayBps()); err != nil {
			t.Fatalf("decay failed: %v", err)
		}
	}
	if b, _ := sat.GetBoostBps("sat-hop2"); b != 0 {
		t.Fatalf("expected decay floor 0, got %d", b)
	}
}

func TestGuardsAndIdentifierHygiene(t *testing.T) {
	g := NewCollusionAuditGraph()
	if err := g.AddInvite("self", "self"); err == nil {
		t.Fatal("expected self-invite error")
	}
	if err := g.AddEdge("self", "self"); err == nil {
		t.Fatal("expected self-edge error")
	}
	if err := g.AddInvite("p1", "c1"); err != nil {
		t.Fatalf("valid invite failed: %v", err)
	}
	if err := g.AddInvite("p2", "c1"); err == nil {
		t.Fatal("expected duplicate parent error")
	}
	for _, bad := range []string{"bad|id", "bad\x00id", "   ", strings.Repeat("x", MaxPeerIDLen+1), strings.Repeat("😀", 33)} {
		if _, err := g.AddPeer(bad, nil); err == nil {
			t.Fatalf("expected invalid peer error for len=%d", len(bad))
		}
	}
	if _, err := g.AddPeer(strings.Repeat("😀", 32), nil); err != nil {
		t.Fatalf("expected 128-byte UTF-8 peer to succeed, got %v", err)
	}
}
