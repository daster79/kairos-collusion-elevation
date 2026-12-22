// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Kairos Collusion Elevation Contributors

// Package elevation implements Kairos Collusion Elevation v1.0.0:
// 3-hop bidirectional depth-decaying graph collusion audit elevation (50% / 25% / 12.5%)
// with strict hop-4 containment, depth >= 31 shift-wrap immunity, cycle-safe BFS on
// invitation trees and general undirected graphs, 10,000 bps saturation, and -250 bps clean decay.
package elevation

import (
	"errors"
	"fmt"
	"strings"
)

const (
	BpsDenominator         int32 = 10_000
	DefaultMaxFlagDepth    int   = 3
	DefaultInitialBoostBps int32 = 2_500
	DefaultCleanDecayBps   int32 = 250
	DefaultBaseAuditRate   int32 = 800
	MaxPeerIDLen           int   = 128
)

// Options configures a CollusionAuditGraph instance.
type Options struct {
	MaxFlagDepth           int
	DefaultInitialBoostBps int32
	CleanDecayBps          int32
	BaseAuditRateBps       int32
	HasBaseAuditRateBps    bool
}

// ElevationTarget represents a single peer elevated by bidirectional BFS.
type ElevationTarget struct {
	PeerID   string
	Depth    int
	BoostBps int32
}

// PeerElevationState is an immutable snapshot of a peer's audit boost state.
type PeerElevationState struct {
	PeerID                string
	BaseAuditRateBps      int32
	AuditBoostBps         int32
	EffectiveAuditRateBps int32
	SlashCount            uint64
	CleanAuditCount       uint64
}

// ElevationApplication summarizes a slash elevation applied to origin and neighbors.
type ElevationApplication struct {
	OriginID                string
	InitialBoostBps         int32
	OriginBoostBpsAfter     int32
	OriginAuditRateBpsAfter int32
	PropagatedPeers         int
	Targets                 []ElevationTarget
}

// CleanDecayResult summarizes a clean audit decay step on a peer.
type CleanDecayResult struct {
	PeerID                     string
	PreviousBoostBps           int32
	DecayAppliedBps            int32
	AuditBoostBpsAfter         int32
	EffectiveAuditRateBpsAfter int32
}

// ComputeHopBoostBps computes floor(initialBoostBps / 2^depth) for 1 <= depth <= min(maxFlagDepth, 30),
// returning 0 otherwise. Enforces depth >= 31 -> 0 shift-wrap immunity.
func ComputeHopBoostBps(initialBoostBps int32, depth int, maxFlagDepth int) int32 {
	if initialBoostBps <= 0 || maxFlagDepth <= 0 || depth < 1 || depth > maxFlagDepth || depth >= 31 {
		return 0
	}
	return int32(uint32(initialBoostBps) >> uint(depth))
}

func isASCIIWhitespace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == '\f' || b == '\v'
}

func trimASCIIWhitespace(s string) string {
	start := 0
	end := len(s)
	for start < end && isASCIIWhitespace(s[start]) {
		start++
	}
	for end > start && isASCIIWhitespace(s[end-1]) {
		end--
	}
	return s[start:end]
}

func requireCleanID(raw string, label string) (string, error) {
	if strings.IndexByte(raw, '|') >= 0 || strings.IndexByte(raw, 0) >= 0 {
		return "", fmt.Errorf("kairos-collusion-elevation: %s must not contain '|' delimiter or NUL", label)
	}
	trimmed := trimASCIIWhitespace(raw)
	if len(trimmed) == 0 {
		return "", fmt.Errorf("kairos-collusion-elevation: empty %s", label)
	}
	if len(trimmed) > MaxPeerIDLen {
		return "", fmt.Errorf("kairos-collusion-elevation: %s exceeds %d UTF-8 bytes", label, MaxPeerIDLen)
	}
	return trimmed, nil
}

func requireBps(v int32, label string, allowZero bool) error {
	minVal := int32(1)
	if allowZero {
		minVal = 0
	}
	if v < minVal || v > BpsDenominator {
		return fmt.Errorf("kairos-collusion-elevation: %s must be in [%d, %d] (got %d)", label, minVal, BpsDenominator, v)
	}
	return nil
}

func saturatingAddBps(cur int32, delta int32) int32 {
	if delta <= 0 {
		return cur
	}
	headroom := BpsDenominator - cur
	if delta >= headroom {
		return BpsDenominator
	}
	return cur + delta
}

type mutablePeer struct {
	peerID           string
	baseAuditRateBps int32
	auditBoostBps    int32
	slashCount       uint64
	cleanAuditCount  uint64
}

func (p *mutablePeer) effectiveAuditRateBps() int32 {
	sum := p.baseAuditRateBps + p.auditBoostBps
	if sum > BpsDenominator {
		return BpsDenominator
	}
	return sum
}

func (p *mutablePeer) snapshot() PeerElevationState {
	return PeerElevationState{
		PeerID:                p.peerID,
		BaseAuditRateBps:      p.baseAuditRateBps,
		AuditBoostBps:         p.auditBoostBps,
		EffectiveAuditRateBps: p.effectiveAuditRateBps(),
		SlashCount:            p.slashCount,
		CleanAuditCount:       p.cleanAuditCount,
	}
}

// CollusionAuditGraph tracks invitation trees, undirected collusion edges,
// and per-peer audit boost states with deterministic traversal ordering.
type CollusionAuditGraph struct {
	maxFlagDepth           int
	defaultInitialBoostBps int32
	cleanDecayBps          int32
	baseAuditRateBps       int32

	peerOrder  []string
	parents    map[string]string
	children   map[string][]string
	undirected map[string][]string
	peers      map[string]*mutablePeer
}

// NewCollusionAuditGraph creates a graph with default options.
func NewCollusionAuditGraph() *CollusionAuditGraph {
	g, err := NewCollusionAuditGraphWithOptions(Options{})
	if err != nil {
		panic(err)
	}
	return g
}

// NewCollusionAuditGraphWithOptions creates a validated graph with custom options.
func NewCollusionAuditGraphWithOptions(opts Options) (*CollusionAuditGraph, error) {
	maxDepth := opts.MaxFlagDepth
	if maxDepth == 0 {
		maxDepth = DefaultMaxFlagDepth
	}
	if maxDepth < 0 {
		return nil, fmt.Errorf("kairos-collusion-elevation: maxFlagDepth must be positive (got %d)", maxDepth)
	}
	initBoost := opts.DefaultInitialBoostBps
	if initBoost == 0 {
		initBoost = DefaultInitialBoostBps
	}
	if err := requireBps(initBoost, "defaultInitialBoostBps", false); err != nil {
		return nil, err
	}
	decay := opts.CleanDecayBps
	if decay == 0 {
		decay = DefaultCleanDecayBps
	}
	if err := requireBps(decay, "cleanDecayBps", false); err != nil {
		return nil, err
	}
	baseRate := DefaultBaseAuditRate
	if opts.HasBaseAuditRateBps {
		baseRate = opts.BaseAuditRateBps
	} else if opts.BaseAuditRateBps != 0 {
		baseRate = opts.BaseAuditRateBps
	}
	if err := requireBps(baseRate, "baseAuditRateBps", true); err != nil {
		return nil, err
	}

	return &CollusionAuditGraph{
		maxFlagDepth:           maxDepth,
		defaultInitialBoostBps: initBoost,
		cleanDecayBps:          decay,
		baseAuditRateBps:       baseRate,
		parents:                make(map[string]string),
		children:               make(map[string][]string),
		undirected:             make(map[string][]string),
		peers:                  make(map[string]*mutablePeer),
	}, nil
}

func (g *CollusionAuditGraph) MaxFlagDepth() int             { return g.maxFlagDepth }
func (g *CollusionAuditGraph) DefaultInitialBoostBps() int32 { return g.defaultInitialBoostBps }
func (g *CollusionAuditGraph) CleanDecayBps() int32          { return g.cleanDecayBps }
func (g *CollusionAuditGraph) BaseAuditRateBps() int32       { return g.baseAuditRateBps }

func (g *CollusionAuditGraph) ensurePeer(cleanID string, customBaseRate *int32) (*mutablePeer, error) {
	if p, ok := g.peers[cleanID]; ok {
		if customBaseRate != nil {
			if err := requireBps(*customBaseRate, "baseAuditRateBps", true); err != nil {
				return nil, err
			}
			p.baseAuditRateBps = *customBaseRate
		}
		return p, nil
	}
	base := g.baseAuditRateBps
	if customBaseRate != nil {
		if err := requireBps(*customBaseRate, "baseAuditRateBps", true); err != nil {
			return nil, err
		}
		base = *customBaseRate
	}
	p := &mutablePeer{peerID: cleanID, baseAuditRateBps: base}
	g.peerOrder = append(g.peerOrder, cleanID)
	g.peers[cleanID] = p
	return p, nil
}

// AddPeer registers a peer (or updates its base rate if customBaseRate != nil).
func (g *CollusionAuditGraph) AddPeer(peerID string, customBaseRate *int32) (PeerElevationState, error) {
	id, err := requireCleanID(peerID, "peerId")
	if err != nil {
		return PeerElevationState{}, err
	}
	p, err := g.ensurePeer(id, customBaseRate)
	if err != nil {
		return PeerElevationState{}, err
	}
	return p.snapshot(), nil
}

// AddInvite records a directed parent -> child invitation edge.
func (g *CollusionAuditGraph) AddInvite(inviterID string, inviteeID string) error {
	inviter, err := requireCleanID(inviterID, "inviterId")
	if err != nil {
		return err
	}
	invitee, err := requireCleanID(inviteeID, "inviteeId")
	if err != nil {
		return err
	}
	if inviter == invitee {
		return errors.New("kairos-collusion-elevation: peer cannot invite itself")
	}
	if _, exists := g.parents[invitee]; exists {
		return fmt.Errorf("kairos-collusion-elevation: invite parent already exists for %q", invitee)
	}
	if _, err := g.ensurePeer(inviter, nil); err != nil {
		return err
	}
	if _, err := g.ensurePeer(invitee, nil); err != nil {
		return err
	}
	g.parents[invitee] = inviter
	g.children[inviter] = append(g.children[inviter], invitee)
	return nil
}

// AddEdge records an idempotent undirected edge between peerA and peerB.
func (g *CollusionAuditGraph) AddEdge(peerA string, peerB string) error {
	a, err := requireCleanID(peerA, "peerA")
	if err != nil {
		return err
	}
	b, err := requireCleanID(peerB, "peerB")
	if err != nil {
		return err
	}
	if a == b {
		return errors.New("kairos-collusion-elevation: self-loop edges are not allowed")
	}
	if _, err := g.ensurePeer(a, nil); err != nil {
		return err
	}
	if _, err := g.ensurePeer(b, nil); err != nil {
		return err
	}
	g.appendUndirected(a, b)
	g.appendUndirected(b, a)
	return nil
}

func (g *CollusionAuditGraph) appendUndirected(from string, to string) {
	list := g.undirected[from]
	for _, existing := range list {
		if existing == to {
			return
		}
	}
	g.undirected[from] = append(list, to)
}

// GetBoostBps returns the current elevated audit boost in basis points.
func (g *CollusionAuditGraph) GetBoostBps(peerID string) (int32, error) {
	id, err := requireCleanID(peerID, "peerId")
	if err != nil {
		return 0, err
	}
	if p, ok := g.peers[id]; ok {
		return p.auditBoostBps, nil
	}
	return 0, nil
}

// GetAuditRateBps returns min(10000, baseAuditRateBps + auditBoostBps).
func (g *CollusionAuditGraph) GetAuditRateBps(peerID string) (int32, error) {
	id, err := requireCleanID(peerID, "peerId")
	if err != nil {
		return 0, err
	}
	if p, ok := g.peers[id]; ok {
		return p.effectiveAuditRateBps(), nil
	}
	return g.baseAuditRateBps, nil
}

type bfsHop struct {
	id    string
	depth int
}

// ComputeBidirectionalElevation computes cycle-safe shortest-path BFS elevation targets
// up to min(maxFlagDepth, 30) hops without mutating graph state.
func (g *CollusionAuditGraph) ComputeBidirectionalElevation(
	originID string,
	initialBoostBps int32,
) ([]ElevationTarget, error) {
	origin, err := requireCleanID(originID, "originId")
	if err != nil {
		return nil, err
	}
	targets := make([]ElevationTarget, 0)
	visited := map[string]struct{}{origin: {}}
	queue := []bfsHop{{id: origin, depth: 0}}

	for head := 0; head < len(queue); head++ {
		cur := queue[head]
		if cur.depth >= g.maxFlagDepth {
			continue
		}
		nextDepth := cur.depth + 1
		boostBps := ComputeHopBoostBps(initialBoostBps, nextDepth, g.maxFlagDepth)
		if boostBps <= 0 {
			continue
		}

		if parent, ok := g.parents[cur.id]; ok {
			if _, seen := visited[parent]; !seen {
				visited[parent] = struct{}{}
				targets = append(targets, ElevationTarget{PeerID: parent, Depth: nextDepth, BoostBps: boostBps})
				queue = append(queue, bfsHop{id: parent, depth: nextDepth})
			}
		}
		for _, child := range g.children[cur.id] {
			if _, seen := visited[child]; seen {
				continue
			}
			visited[child] = struct{}{}
			targets = append(targets, ElevationTarget{PeerID: child, Depth: nextDepth, BoostBps: boostBps})
			queue = append(queue, bfsHop{id: child, depth: nextDepth})
		}
		for _, nb := range g.undirected[cur.id] {
			if _, seen := visited[nb]; seen {
				continue
			}
			visited[nb] = struct{}{}
			targets = append(targets, ElevationTarget{PeerID: nb, Depth: nextDepth, BoostBps: boostBps})
			queue = append(queue, bfsHop{id: nb, depth: nextDepth})
		}
	}
	return targets, nil
}

// ApplyElevation elevates originID and all BFS targets with saturation at 10,000 bps.
func (g *CollusionAuditGraph) ApplyElevation(
	originID string,
	initialBoostBps int32,
) (ElevationApplication, error) {
	origin, err := requireCleanID(originID, "originId")
	if err != nil {
		return ElevationApplication{}, err
	}
	if initialBoostBps < 0 {
		return ElevationApplication{}, fmt.Errorf(
			"kairos-collusion-elevation: initialBoostBps must be non-negative (got %d)", initialBoostBps)
	}
	originPeer, err := g.ensurePeer(origin, nil)
	if err != nil {
		return ElevationApplication{}, err
	}
	originPeer.slashCount++
	originPeer.auditBoostBps = saturatingAddBps(originPeer.auditBoostBps, initialBoostBps)

	targets, err := g.ComputeBidirectionalElevation(origin, initialBoostBps)
	if err != nil {
		return ElevationApplication{}, err
	}
	for _, t := range targets {
		p, err := g.ensurePeer(t.PeerID, nil)
		if err != nil {
			return ElevationApplication{}, err
		}
		p.auditBoostBps = saturatingAddBps(p.auditBoostBps, t.BoostBps)
	}

	return ElevationApplication{
		OriginID:                origin,
		InitialBoostBps:         initialBoostBps,
		OriginBoostBpsAfter:     originPeer.auditBoostBps,
		OriginAuditRateBpsAfter: originPeer.effectiveAuditRateBps(),
		PropagatedPeers:         len(targets),
		Targets:                 targets,
	}, nil
}

// RecordCleanAudit decays peerID's audit boost by decayBps (clamped at 0).
func (g *CollusionAuditGraph) RecordCleanAudit(peerID string, decayBps int32) (CleanDecayResult, error) {
	id, err := requireCleanID(peerID, "peerId")
	if err != nil {
		return CleanDecayResult{}, err
	}
	if err := requireBps(decayBps, "decayBps", true); err != nil {
		return CleanDecayResult{}, err
	}
	p, ok := g.peers[id]
	if !ok {
		return CleanDecayResult{}, fmt.Errorf("kairos-collusion-elevation: unknown peer %q", id)
	}
	prev := p.auditBoostBps
	next := prev - decayBps
	if next < 0 {
		next = 0
	}
	p.auditBoostBps = next
	p.cleanAuditCount++
	return CleanDecayResult{
		PeerID:                     id,
		PreviousBoostBps:           prev,
		DecayAppliedBps:            prev - next,
		AuditBoostBpsAfter:         next,
		EffectiveAuditRateBpsAfter: p.effectiveAuditRateBps(),
	}, nil
}

// FormatTargets formats targets as deterministic "peer:depth:boost,..." string.
func FormatTargets(targets []ElevationTarget) string {
	var sb strings.Builder
	for i, t := range targets {
		if i > 0 {
			sb.WriteByte(',')
		}
		fmt.Fprintf(&sb, "%s:%d:%d", t.PeerID, t.Depth, t.BoostBps)
	}
	return sb.String()
}
