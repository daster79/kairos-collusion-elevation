// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Kairos Collusion Elevation Contributors
//
// Kairos Collusion Elevation v1.0.0 — Zero-Dependency Rust Reference Implementation.
// Builds cleanly with zero crates:
//   rustc --test -D warnings rust/kairos_collusion_elevation.rs
//   rustc -O -D warnings rust/kairos_collusion_elevation.rs

use std::collections::{HashMap, HashSet, VecDeque};

pub const BPS_DENOMINATOR: i32 = 10_000;
pub const DEFAULT_MAX_FLAG_DEPTH: usize = 3;
pub const DEFAULT_INITIAL_BOOST_BPS: i32 = 2_500;
pub const DEFAULT_CLEAN_DECAY_BPS: i32 = 250;
pub const DEFAULT_BASE_AUDIT_RATE_BPS: i32 = 800;
pub const MAX_PEER_ID_LEN: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElevationTarget {
    pub peer_id: String,
    pub depth: usize,
    pub boost_bps: i32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerElevationState {
    pub peer_id: String,
    pub base_audit_rate_bps: i32,
    pub audit_boost_bps: i32,
    pub effective_audit_rate_bps: i32,
    pub slash_count: u64,
    pub clean_audit_count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElevationApplication {
    pub origin_id: String,
    pub initial_boost_bps: i32,
    pub origin_boost_bps_after: i32,
    pub origin_audit_rate_bps_after: i32,
    pub propagated_peers: usize,
    pub targets: Vec<ElevationTarget>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleanDecayResult {
    pub peer_id: String,
    pub previous_boost_bps: i32,
    pub decay_applied_bps: i32,
    pub audit_boost_bps_after: i32,
    pub effective_audit_rate_bps_after: i32,
}

pub fn compute_hop_boost_bps(initial_boost_bps: i32, depth: usize, max_flag_depth: usize) -> i32 {
    if initial_boost_bps <= 0 || max_flag_depth == 0 || depth < 1 || depth > max_flag_depth || depth >= 31 {
        return 0;
    }
    ((initial_boost_bps as u32) >> (depth as u32)) as i32
}

fn is_ascii_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0C | 0x0B)
}

fn require_clean_id(raw: &str, label: &str) -> Result<String, String> {
    if raw.bytes().any(|b| b == b'|' || b == 0) {
        return Err(format!(
            "kairos-collusion-elevation: {label} must not contain '|' delimiter or NUL"
        ));
    }
    let bytes = raw.as_bytes();
    let mut start = 0usize;
    let mut end = bytes.len();
    while start < end && is_ascii_ws(bytes[start]) {
        start += 1;
    }
    while end > start && is_ascii_ws(bytes[end - 1]) {
        end -= 1;
    }
    let trimmed = &raw[start..end];
    if trimmed.is_empty() {
        return Err(format!("kairos-collusion-elevation: empty {label}"));
    }
    if trimmed.len() > MAX_PEER_ID_LEN {
        return Err(format!(
            "kairos-collusion-elevation: {label} exceeds {MAX_PEER_ID_LEN} UTF-8 bytes"
        ));
    }
    Ok(trimmed.to_string())
}

fn require_bps(value: i32, label: &str, allow_zero: bool) -> Result<i32, String> {
    let min_v = if allow_zero { 0 } else { 1 };
    if value < min_v || value > BPS_DENOMINATOR {
        return Err(format!(
            "kairos-collusion-elevation: {label} must be in [{min_v}, {BPS_DENOMINATOR}] (got {value})"
        ));
    }
    Ok(value)
}

fn saturating_add_bps(cur: i32, delta: i32) -> i32 {
    if delta <= 0 {
        return cur;
    }
    let headroom = BPS_DENOMINATOR - cur;
    if delta >= headroom {
        BPS_DENOMINATOR
    } else {
        cur + delta
    }
}

#[derive(Debug, Clone)]
struct MutablePeer {
    peer_id: String,
    base_audit_rate_bps: i32,
    audit_boost_bps: i32,
    slash_count: u64,
    clean_audit_count: u64,
}

impl MutablePeer {
    fn effective_audit_rate_bps(&self) -> i32 {
        (self.base_audit_rate_bps + self.audit_boost_bps).min(BPS_DENOMINATOR)
    }

    fn snapshot(&self) -> PeerElevationState {
        PeerElevationState {
            peer_id: self.peer_id.clone(),
            base_audit_rate_bps: self.base_audit_rate_bps,
            audit_boost_bps: self.audit_boost_bps,
            effective_audit_rate_bps: self.effective_audit_rate_bps(),
            slash_count: self.slash_count,
            clean_audit_count: self.clean_audit_count,
        }
    }
}

pub struct CollusionAuditGraph {
    max_flag_depth: usize,
    default_initial_boost_bps: i32,
    clean_decay_bps: i32,
    base_audit_rate_bps: i32,
    peer_order: Vec<String>,
    parents: HashMap<String, String>,
    children: HashMap<String, Vec<String>>,
    undirected: HashMap<String, Vec<String>>,
    peers: HashMap<String, MutablePeer>,
}

impl CollusionAuditGraph {
    pub fn new(
        max_flag_depth: usize,
        default_initial_boost_bps: i32,
        clean_decay_bps: i32,
        base_audit_rate_bps: i32,
    ) -> Result<Self, String> {
        if max_flag_depth == 0 {
            return Err("kairos-collusion-elevation: maxFlagDepth must be positive".to_string());
        }
        Ok(Self {
            max_flag_depth,
            default_initial_boost_bps: require_bps(default_initial_boost_bps, "defaultInitialBoostBps", false)?,
            clean_decay_bps: require_bps(clean_decay_bps, "cleanDecayBps", false)?,
            base_audit_rate_bps: require_bps(base_audit_rate_bps, "baseAuditRateBps", true)?,
            peer_order: Vec::new(),
            parents: HashMap::new(),
            children: HashMap::new(),
            undirected: HashMap::new(),
            peers: HashMap::new(),
        })
    }

    pub fn with_defaults() -> Self {
        Self::new(
            DEFAULT_MAX_FLAG_DEPTH,
            DEFAULT_INITIAL_BOOST_BPS,
            DEFAULT_CLEAN_DECAY_BPS,
            DEFAULT_BASE_AUDIT_RATE_BPS,
        )
        .expect("default config is valid")
    }

    pub fn max_flag_depth(&self) -> usize {
        self.max_flag_depth
    }

    pub fn default_initial_boost_bps(&self) -> i32 {
        self.default_initial_boost_bps
    }

    pub fn clean_decay_bps(&self) -> i32 {
        self.clean_decay_bps
    }

    pub fn base_audit_rate_bps(&self) -> i32 {
        self.base_audit_rate_bps
    }

    pub fn peer_ids(&self) -> &[String] {
        &self.peer_order
    }

    fn ensure_peer(&mut self, clean_id: &str, custom_base_rate: Option<i32>) -> Result<&mut MutablePeer, String> {
        if let Some(rate) = custom_base_rate {
            require_bps(rate, "baseAuditRateBps", true)?;
        }
        if !self.peers.contains_key(clean_id) {
            let base = custom_base_rate.unwrap_or(self.base_audit_rate_bps);
            self.peer_order.push(clean_id.to_string());
            self.peers.insert(
                clean_id.to_string(),
                MutablePeer {
                    peer_id: clean_id.to_string(),
                    base_audit_rate_bps: base,
                    audit_boost_bps: 0,
                    slash_count: 0,
                    clean_audit_count: 0,
                },
            );
        } else if let Some(rate) = custom_base_rate {
            if let Some(peer) = self.peers.get_mut(clean_id) {
                peer.base_audit_rate_bps = rate;
            }
        }
        Ok(self.peers.get_mut(clean_id).expect("peer inserted"))
    }

    pub fn add_peer(&mut self, peer_id: &str, custom_base_rate: Option<i32>) -> Result<PeerElevationState, String> {
        let id = require_clean_id(peer_id, "peerId")?;
        let peer = self.ensure_peer(&id, custom_base_rate)?;
        Ok(peer.snapshot())
    }

    pub fn add_invite(&mut self, inviter_id: &str, invitee_id: &str) -> Result<(), String> {
        let inviter = require_clean_id(inviter_id, "inviterId")?;
        let invitee = require_clean_id(invitee_id, "inviteeId")?;
        if inviter == invitee {
            return Err("kairos-collusion-elevation: peer cannot invite itself".to_string());
        }
        if self.parents.contains_key(&invitee) {
            return Err(format!(
                "kairos-collusion-elevation: invite parent already exists for \"{invitee}\""
            ));
        }
        self.ensure_peer(&inviter, None)?;
        self.ensure_peer(&invitee, None)?;
        self.parents.insert(invitee.clone(), inviter.clone());
        self.children.entry(inviter).or_default().push(invitee);
        Ok(())
    }

    pub fn add_edge(&mut self, peer_a: &str, peer_b: &str) -> Result<(), String> {
        let a = require_clean_id(peer_a, "peerA")?;
        let b = require_clean_id(peer_b, "peerB")?;
        if a == b {
            return Err("kairos-collusion-elevation: self-loop edges are not allowed".to_string());
        }
        self.ensure_peer(&a, None)?;
        self.ensure_peer(&b, None)?;
        let list_a = self.undirected.entry(a.clone()).or_default();
        if !list_a.iter().any(|x| x == &b) {
            list_a.push(b.clone());
        }
        let list_b = self.undirected.entry(b).or_default();
        if !list_b.iter().any(|x| x == &a) {
            list_b.push(a);
        }
        Ok(())
    }

    pub fn get_boost_bps(&self, peer_id: &str) -> Result<i32, String> {
        let id = require_clean_id(peer_id, "peerId")?;
        Ok(self.peers.get(&id).map_or(0, |p| p.audit_boost_bps))
    }

    pub fn get_audit_rate_bps(&self, peer_id: &str) -> Result<i32, String> {
        let id = require_clean_id(peer_id, "peerId")?;
        Ok(self
            .peers
            .get(&id)
            .map_or(self.base_audit_rate_bps, |p| p.effective_audit_rate_bps()))
    }

    pub fn compute_bidirectional_elevation(
        &self,
        origin_id: &str,
        initial_boost_bps: i32,
    ) -> Result<Vec<ElevationTarget>, String> {
        let origin = require_clean_id(origin_id, "originId")?;
        let mut targets = Vec::new();
        let mut visited: HashSet<String> = HashSet::new();
        visited.insert(origin.clone());
        let mut queue: VecDeque<(String, usize)> = VecDeque::new();
        queue.push_back((origin, 0));

        while let Some((cur_id, cur_depth)) = queue.pop_front() {
            if cur_depth >= self.max_flag_depth {
                continue;
            }
            let next_depth = cur_depth + 1;
            let boost_bps = compute_hop_boost_bps(initial_boost_bps, next_depth, self.max_flag_depth);
            if boost_bps <= 0 {
                continue;
            }

            if let Some(parent) = self.parents.get(&cur_id) {
                if visited.insert(parent.clone()) {
                    targets.push(ElevationTarget {
                        peer_id: parent.clone(),
                        depth: next_depth,
                        boost_bps,
                    });
                    queue.push_back((parent.clone(), next_depth));
                }
            }
            if let Some(kids) = self.children.get(&cur_id) {
                for child in kids {
                    if visited.insert(child.clone()) {
                        targets.push(ElevationTarget {
                            peer_id: child.clone(),
                            depth: next_depth,
                            boost_bps,
                        });
                        queue.push_back((child.clone(), next_depth));
                    }
                }
            }
            if let Some(undir) = self.undirected.get(&cur_id) {
                for nb in undir {
                    if visited.insert(nb.clone()) {
                        targets.push(ElevationTarget {
                            peer_id: nb.clone(),
                            depth: next_depth,
                            boost_bps,
                        });
                        queue.push_back((nb.clone(), next_depth));
                    }
                }
            }
        }
        Ok(targets)
    }

    pub fn apply_elevation(
        &mut self,
        origin_id: &str,
        initial_boost_bps: i32,
    ) -> Result<ElevationApplication, String> {
        let origin = require_clean_id(origin_id, "originId")?;
        if initial_boost_bps < 0 {
            return Err("kairos-collusion-elevation: initialBoostBps must be non-negative".to_string());
        }
        {
            let origin_peer = self.ensure_peer(&origin, None)?;
            origin_peer.slash_count += 1;
            origin_peer.audit_boost_bps = saturating_add_bps(origin_peer.audit_boost_bps, initial_boost_bps);
        }

        let targets = self.compute_bidirectional_elevation(&origin, initial_boost_bps)?;
        for t in &targets {
            let peer = self.ensure_peer(&t.peer_id, None)?;
            peer.audit_boost_bps = saturating_add_bps(peer.audit_boost_bps, t.boost_bps);
        }

        let updated = self.peers.get(&origin).expect("origin exists");
        Ok(ElevationApplication {
            origin_id: origin,
            initial_boost_bps,
            origin_boost_bps_after: updated.audit_boost_bps,
            origin_audit_rate_bps_after: updated.effective_audit_rate_bps(),
            propagated_peers: targets.len(),
            targets,
        })
    }

    pub fn record_clean_audit(
        &mut self,
        peer_id: &str,
        decay_bps: Option<i32>,
    ) -> Result<CleanDecayResult, String> {
        let id = require_clean_id(peer_id, "peerId")?;
        let decay = require_bps(decay_bps.unwrap_or(self.clean_decay_bps), "decayBps", true)?;
        let peer = self
            .peers
            .get_mut(&id)
            .ok_or_else(|| format!("kairos-collusion-elevation: unknown peer \"{id}\""))?;
        let prev = peer.audit_boost_bps;
        let next = (prev - decay).max(0);
        peer.audit_boost_bps = next;
        peer.clean_audit_count += 1;
        Ok(CleanDecayResult {
            peer_id: id,
            previous_boost_bps: prev,
            decay_applied_bps: prev - next,
            audit_boost_bps_after: next,
            effective_audit_rate_bps_after: peer.effective_audit_rate_bps(),
        })
    }
}

pub fn format_targets(targets: &[ElevationTarget]) -> String {
    targets
        .iter()
        .map(|t| format!("{}:{}:{}", t.peer_id, t.depth, t.boost_bps))
        .collect::<Vec<_>>()
        .join(",")
}

pub fn run_canonical_conformance_json() -> String {
    // 1. 8-node bidirectional invitation chain (n0..n7)
    let mut chain = CollusionAuditGraph::with_defaults();
    for i in 0..7 {
        chain
            .add_invite(&format!("n{i}"), &format!("n{}", i + 1))
            .expect("chain invite");
    }
    let chain_res = chain
        .apply_elevation("n3", DEFAULT_INITIAL_BOOST_BPS)
        .expect("chain apply");
    let chain_order = format_targets(&chain_res.targets);
    assert_eq!(chain_res.propagated_peers, 6);
    assert_eq!(
        chain_order,
        "n2:1:1250,n4:1:1250,n1:2:625,n5:2:625,n0:3:312,n6:3:312"
    );
    assert_eq!(chain.get_boost_bps("n7").unwrap(), 0);

    // 2. Cartel subtree
    let mut cartel = CollusionAuditGraph::with_defaults();
    cartel.add_invite("root", "lt-a").unwrap();
    cartel.add_invite("root", "lt-b").unwrap();
    cartel.add_invite("lt-a", "leaf-a1").unwrap();
    cartel.add_invite("lt-a", "leaf-a2").unwrap();
    cartel.add_invite("lt-b", "leaf-b1").unwrap();
    cartel.add_invite("leaf-a1", "sub-a1").unwrap();
    cartel.add_invite("sub-a1", "deep-a1").unwrap();
    cartel.add_invite("leaf-b1", "far-b1").unwrap();
    let cartel_res = cartel
        .apply_elevation("leaf-a1", DEFAULT_INITIAL_BOOST_BPS)
        .unwrap();
    let cartel_order = format_targets(&cartel_res.targets);
    assert_eq!(cartel_res.propagated_peers, 6);
    assert_eq!(cartel.get_boost_bps("leaf-b1").unwrap(), 0);

    // 3. Shift-wrap immunity on 37-node deep chain (d0..d36, maxFlagDepth=40, initialBoost=0x40000000)
    let mut deep = CollusionAuditGraph::new(
        40,
        DEFAULT_INITIAL_BOOST_BPS,
        DEFAULT_CLEAN_DECAY_BPS,
        DEFAULT_BASE_AUDIT_RATE_BPS,
    )
    .unwrap();
    for i in 0..36 {
        deep.add_invite(&format!("d{i}"), &format!("d{}", i + 1)).unwrap();
    }
    let deep_targets = deep.compute_bidirectional_elevation("d0", 0x4000_0000).unwrap();
    assert_eq!(deep_targets.len(), 30);
    assert_eq!(deep_targets[29].depth, 30);
    assert_eq!(deep_targets[29].boost_bps, 1);

    // 4. Cycle-safe general undirected graph
    let mut cycle = CollusionAuditGraph::with_defaults();
    for (a, b) in [
        ("c0", "c1"),
        ("c1", "c2"),
        ("c2", "c0"),
        ("c1", "c3"),
        ("c2", "c3"),
        ("c3", "c4"),
        ("c4", "c5"),
        ("c4", "c1"),
        ("c5", "c6"),
        ("c0", "c1"),
    ] {
        cycle.add_edge(a, b).unwrap();
    }
    let cycle_res = cycle.apply_elevation("c0", DEFAULT_INITIAL_BOOST_BPS).unwrap();
    let cycle_order = format_targets(&cycle_res.targets);
    assert_eq!(cycle_res.propagated_peers, 5);
    assert_eq!(cycle.get_boost_bps("c6").unwrap(), 0);

    // 5. Saturation at 10,000 bps and clean audit decay (-250 bps) with 0 floor
    let mut sat = CollusionAuditGraph::new(
        DEFAULT_MAX_FLAG_DEPTH,
        DEFAULT_INITIAL_BOOST_BPS,
        DEFAULT_CLEAN_DECAY_BPS,
        800,
    )
    .unwrap();
    sat.add_invite("sat-origin", "sat-hop1").unwrap();
    sat.add_invite("sat-hop1", "sat-hop2").unwrap();
    for _ in 0..5 {
        sat.apply_elevation("sat-origin", DEFAULT_INITIAL_BOOST_BPS).unwrap();
    }
    let sat_origin_boost_5 = sat.get_boost_bps("sat-origin").unwrap();
    let sat_origin_rate_5 = sat.get_audit_rate_bps("sat-origin").unwrap();
    let sat_hop1_boost_5 = sat.get_boost_bps("sat-hop1").unwrap();
    let sat_hop1_rate_5 = sat.get_audit_rate_bps("sat-hop1").unwrap();
    let sat_hop2_boost_5 = sat.get_boost_bps("sat-hop2").unwrap();
    assert_eq!(sat_origin_boost_5, BPS_DENOMINATOR);

    let d1 = sat.record_clean_audit("sat-origin", None).unwrap();
    for _ in 0..3 {
        sat.record_clean_audit("sat-origin", None).unwrap();
    }
    let sat_origin_boost_d4 = sat.get_boost_bps("sat-origin").unwrap();
    let sat_origin_rate_d4 = sat.get_audit_rate_bps("sat-origin").unwrap();

    for _ in 0..12 {
        sat.record_clean_audit("sat-hop2", None).unwrap();
    }
    let sat_hop2_boost_12 = sat.get_boost_bps("sat-hop2").unwrap();
    let d13 = sat.record_clean_audit("sat-hop2", None).unwrap();
    assert_eq!(d13.audit_boost_bps_after, 0);
    assert_eq!(d13.effective_audit_rate_bps_after, 800);

    // 6. Edge-case & guard checks
    assert_eq!(compute_hop_boost_bps(2_500, 0, 3), 0);
    assert_eq!(compute_hop_boost_bps(2_500, 4, 3), 0);
    assert_eq!(compute_hop_boost_bps(0, 1, 3), 0);
    assert_eq!(compute_hop_boost_bps(-2_500, 1, 3), 0);
    assert_eq!(compute_hop_boost_bps(1, 1, 3), 0);
    assert_eq!(compute_hop_boost_bps(3, 1, 3), 1);
    assert_eq!(compute_hop_boost_bps(3, 2, 3), 0);

    let mut guards = CollusionAuditGraph::with_defaults();
    assert!(guards.add_invite("self", "self").is_err());
    assert!(guards.add_edge("self", "self").is_err());
    guards.add_invite("p1", "c1").unwrap();
    assert!(guards.add_invite("p2", "c1").is_err());
    assert!(guards.add_peer("bad|id", None).is_err());
    assert!(guards.add_peer("bad\0id", None).is_err());
    assert!(guards.add_peer("   ", None).is_err());
    assert!(guards.add_peer(&"x".repeat(MAX_PEER_ID_LEN + 1), None).is_err());
    guards.add_peer(&"😀".repeat(32), None).unwrap();
    assert!(guards.add_peer(&"😀".repeat(33), None).is_err());
    assert!(guards.record_clean_audit("unknown-peer", None).is_err());
    assert!(guards.compute_bidirectional_elevation("isolated-peer", 2_500).unwrap().is_empty());

    format!(
        "{{\"chain_propagated\":{},\"chain_order\":\"{}\",\"chain_origin_boost\":{},\"chain_origin_rate\":{},\
\"chain_hop1_anc_boost\":{},\"chain_hop1_desc_boost\":{},\"chain_hop2_anc_boost\":{},\
\"chain_hop2_desc_boost\":{},\"chain_hop3_anc_boost\":{},\"chain_hop3_desc_boost\":{},\
\"chain_hop4_boost\":{},\"chain_hop4_rate\":{},\"cartel_propagated\":{},\
\"cartel_order\":\"{}\",\"cartel_sibling_boost\":{},\"cartel_uncle_boost\":{},\
\"cartel_cousin_hop4_boost\":{},\"deep_targets_count\":{},\"deep_first_boost\":{},\
\"deep_last_depth\":{},\"deep_last_boost\":{},\"deep_hop31_direct\":{},\
\"deep_hop32_direct\":{},\"deep_hop33_direct\":{},\"deep_hop40_direct\":{},\
\"cycle_propagated\":{},\"cycle_order\":\"{}\",\"cycle_c4_boost\":{},\
\"cycle_c6_hop4_boost\":{},\"sat_origin_boost_after_5\":{},\"sat_origin_rate_after_5\":{},\
\"sat_hop1_boost_after_5\":{},\"sat_hop1_rate_after_5\":{},\"sat_hop2_boost_after_5\":{},\
\"sat_origin_boost_decay1\":{},\"sat_origin_rate_decay1\":{},\"sat_origin_boost_decay4\":{},\
\"sat_origin_rate_decay4\":{},\"sat_hop2_boost_after_12\":{},\"sat_hop2_boost_after_13\":{},\
\"sat_hop2_rate_after_13\":{},\"guard_checks_ok\":true}}",
        chain_res.propagated_peers,
        chain_order,
        chain_res.origin_boost_bps_after,
        chain_res.origin_audit_rate_bps_after,
        chain.get_boost_bps("n2").unwrap(),
        chain.get_boost_bps("n4").unwrap(),
        chain.get_boost_bps("n1").unwrap(),
        chain.get_boost_bps("n5").unwrap(),
        chain.get_boost_bps("n0").unwrap(),
        chain.get_boost_bps("n6").unwrap(),
        chain.get_boost_bps("n7").unwrap(),
        chain.get_audit_rate_bps("n7").unwrap(),
        cartel_res.propagated_peers,
        cartel_order,
        cartel.get_boost_bps("leaf-a2").unwrap(),
        cartel.get_boost_bps("lt-b").unwrap(),
        cartel.get_boost_bps("leaf-b1").unwrap(),
        deep_targets.len(),
        deep_targets[0].boost_bps,
        deep_targets[deep_targets.len() - 1].depth,
        deep_targets[deep_targets.len() - 1].boost_bps,
        compute_hop_boost_bps(0x4000_0000, 31, 40),
        compute_hop_boost_bps(0x4000_0000, 32, 40),
        compute_hop_boost_bps(0x4000_0000, 33, 40),
        compute_hop_boost_bps(0x4000_0000, 40, 40),
        cycle_res.propagated_peers,
        cycle_order,
        cycle.get_boost_bps("c4").unwrap(),
        cycle.get_boost_bps("c6").unwrap(),
        sat_origin_boost_5,
        sat_origin_rate_5,
        sat_hop1_boost_5,
        sat_hop1_rate_5,
        sat_hop2_boost_5,
        d1.audit_boost_bps_after,
        d1.effective_audit_rate_bps_after,
        sat_origin_boost_d4,
        sat_origin_rate_d4,
        sat_hop2_boost_12,
        d13.audit_boost_bps_after,
        d13.effective_audit_rate_bps_after,
    )
}

#[cfg(not(test))]
fn main() {
    println!("{}", run_canonical_conformance_json());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_conformance_passes() {
        let json = run_canonical_conformance_json();
        assert!(json.contains("\"chain_propagated\":6"));
        assert!(json.contains("\"deep_targets_count\":30"));
        assert!(json.contains("\"guard_checks_ok\":true"));
    }

    #[test]
    fn accessors_and_peer_order_are_deterministic() {
        let mut g = CollusionAuditGraph::with_defaults();
        assert_eq!(g.max_flag_depth(), 3);
        assert_eq!(g.default_initial_boost_bps(), 2_500);
        assert_eq!(g.clean_decay_bps(), 250);
        assert_eq!(g.base_audit_rate_bps(), 800);
        let st = g.add_peer("alpha", Some(1_000)).unwrap();
        assert_eq!(st.effective_audit_rate_bps, 1_000);
        g.add_peer("beta", None).unwrap();
        assert_eq!(g.peer_ids(), &["alpha".to_string(), "beta".to_string()]);
    }
}
