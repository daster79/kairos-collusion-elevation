# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Kairos Collusion Elevation Contributors
"""Kairos Collusion Elevation v1.0.0 — Zero-Dependency Python 3 Reference Implementation.

Implements 3-hop bidirectional depth-decaying graph collusion audit elevation
(50% / 25% / 12.5%) with hop-4 containment, depth >= 31 shift-wrap immunity,
cycle-safe shortest-path BFS across invitation trees and general undirected graphs,
10,000 bps saturation, and -250 bps clean audit decay.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
import json
import sys
from typing import Dict, List, Optional, Tuple

BPS_DENOMINATOR: int = 10_000
DEFAULT_MAX_FLAG_DEPTH: int = 3
DEFAULT_INITIAL_BOOST_BPS: int = 2_500
DEFAULT_CLEAN_DECAY_BPS: int = 250
DEFAULT_BASE_AUDIT_RATE_BPS: int = 800
MAX_PEER_ID_LEN: int = 128

_ASCII_WS = " \t\n\r\f\v"


@dataclass(frozen=True)
class ElevationTarget:
    peer_id: str
    depth: int
    boost_bps: int


@dataclass(frozen=True)
class PeerElevationState:
    peer_id: str
    base_audit_rate_bps: int
    audit_boost_bps: int
    effective_audit_rate_bps: int
    slash_count: int
    clean_audit_count: int


@dataclass(frozen=True)
class ElevationApplication:
    origin_id: str
    initial_boost_bps: int
    origin_boost_bps_after: int
    origin_audit_rate_bps_after: int
    propagated_peers: int
    targets: Tuple[ElevationTarget, ...]


@dataclass(frozen=True)
class CleanDecayResult:
    peer_id: str
    previous_boost_bps: int
    decay_applied_bps: int
    audit_boost_bps_after: int
    effective_audit_rate_bps_after: int


def _require_int(value: int, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"kairos-collusion-elevation: {label} must be an int")
    return value


def _require_bps(value: int, label: str, allow_zero: bool = True) -> int:
    _require_int(value, label)
    min_val = 0 if allow_zero else 1
    if value < min_val or value > BPS_DENOMINATOR:
        raise ValueError(
            f"kairos-collusion-elevation: {label} must be in [{min_val}, {BPS_DENOMINATOR}] (got {value})"
        )
    return value


def _require_clean_id(value: str, label: str) -> str:
    if not isinstance(value, str):
        raise TypeError(f"kairos-collusion-elevation: {label} must be a string")
    if "|" in value or "\x00" in value:
        raise ValueError(
            f"kairos-collusion-elevation: {label} must not contain '|' delimiter or NUL"
        )
    trimmed = value.strip(_ASCII_WS)
    if not trimmed:
        raise ValueError(f"kairos-collusion-elevation: empty {label}")
    if len(trimmed.encode("utf-8")) > MAX_PEER_ID_LEN:
        raise ValueError(
            f"kairos-collusion-elevation: {label} exceeds {MAX_PEER_ID_LEN} UTF-8 bytes"
        )
    return trimmed


def _saturating_add_bps(cur: int, delta: int) -> int:
    if delta <= 0:
        return cur
    headroom = BPS_DENOMINATOR - cur
    if delta >= headroom:
        return BPS_DENOMINATOR
    return cur + delta


def compute_hop_boost_bps(
    initial_boost_bps: int,
    depth: int,
    max_flag_depth: int = DEFAULT_MAX_FLAG_DEPTH,
) -> int:
    """Computes floor(initial_boost_bps / 2^depth) for 1 <= depth <= min(max_flag_depth, 30), else 0."""
    if (
        isinstance(initial_boost_bps, bool)
        or isinstance(depth, bool)
        or isinstance(max_flag_depth, bool)
        or not isinstance(initial_boost_bps, int)
        or not isinstance(depth, int)
        or not isinstance(max_flag_depth, int)
    ):
        return 0
    if initial_boost_bps <= 0 or max_flag_depth <= 0 or depth < 1 or depth > max_flag_depth or depth >= 31:
        return 0
    return initial_boost_bps >> depth


@dataclass
class _MutablePeer:
    peer_id: str
    base_audit_rate_bps: int
    audit_boost_bps: int = 0
    slash_count: int = 0
    clean_audit_count: int = 0

    def effective_audit_rate_bps(self) -> int:
        return min(BPS_DENOMINATOR, self.base_audit_rate_bps + self.audit_boost_bps)

    def snapshot(self) -> PeerElevationState:
        return PeerElevationState(
            peer_id=self.peer_id,
            base_audit_rate_bps=self.base_audit_rate_bps,
            audit_boost_bps=self.audit_boost_bps,
            effective_audit_rate_bps=self.effective_audit_rate_bps(),
            slash_count=self.slash_count,
            clean_audit_count=self.clean_audit_count,
        )


class CollusionAuditGraph:
    """3-Hop Bidirectional Depth-Decaying Graph Collusion Audit Elevation Controller."""

    def __init__(
        self,
        max_flag_depth: int = DEFAULT_MAX_FLAG_DEPTH,
        default_initial_boost_bps: int = DEFAULT_INITIAL_BOOST_BPS,
        clean_decay_bps: int = DEFAULT_CLEAN_DECAY_BPS,
        base_audit_rate_bps: int = DEFAULT_BASE_AUDIT_RATE_BPS,
    ) -> None:
        _require_int(max_flag_depth, "max_flag_depth")
        if max_flag_depth <= 0:
            raise ValueError(
                f"kairos-collusion-elevation: max_flag_depth must be positive (got {max_flag_depth})"
            )
        self.max_flag_depth: int = max_flag_depth
        self.default_initial_boost_bps: int = _require_bps(
            default_initial_boost_bps, "default_initial_boost_bps", allow_zero=False
        )
        self.clean_decay_bps: int = _require_bps(
            clean_decay_bps, "clean_decay_bps", allow_zero=False
        )
        self.base_audit_rate_bps: int = _require_bps(
            base_audit_rate_bps, "base_audit_rate_bps", allow_zero=True
        )
        self._parents: Dict[str, str] = {}
        self._children: Dict[str, List[str]] = {}
        self._undirected: Dict[str, List[str]] = {}
        self._peers: Dict[str, _MutablePeer] = {}

    def _ensure_peer(self, clean_id: str, custom_base_rate: Optional[int] = None) -> _MutablePeer:
        peer = self._peers.get(clean_id)
        if peer is None:
            base = (
                self.base_audit_rate_bps
                if custom_base_rate is None
                else _require_bps(custom_base_rate, "base_audit_rate_bps", allow_zero=True)
            )
            peer = _MutablePeer(peer_id=clean_id, base_audit_rate_bps=base)
            self._peers[clean_id] = peer
        elif custom_base_rate is not None:
            peer.base_audit_rate_bps = _require_bps(
                custom_base_rate, "base_audit_rate_bps", allow_zero=True
            )
        return peer

    def add_peer(self, peer_id: str, base_audit_rate_bps: Optional[int] = None) -> PeerElevationState:
        clean = _require_clean_id(peer_id, "peer_id")
        return self._ensure_peer(clean, base_audit_rate_bps).snapshot()

    def add_invite(self, inviter_id: str, invitee_id: str) -> None:
        inviter = _require_clean_id(inviter_id, "inviter_id")
        invitee = _require_clean_id(invitee_id, "invitee_id")
        if inviter == invitee:
            raise ValueError("kairos-collusion-elevation: peer cannot invite itself")
        if invitee in self._parents:
            raise ValueError(
                f'kairos-collusion-elevation: invite parent already exists for "{invitee}"'
            )
        self._ensure_peer(inviter)
        self._ensure_peer(invitee)
        self._parents[invitee] = inviter
        self._children.setdefault(inviter, []).append(invitee)

    def add_edge(self, peer_a: str, peer_b: str) -> None:
        a = _require_clean_id(peer_a, "peer_a")
        b = _require_clean_id(peer_b, "peer_b")
        if a == b:
            raise ValueError("kairos-collusion-elevation: self-loop edges are not allowed")
        self._ensure_peer(a)
        self._ensure_peer(b)
        list_a = self._undirected.setdefault(a, [])
        if b not in list_a:
            list_a.append(b)
        list_b = self._undirected.setdefault(b, [])
        if a not in list_b:
            list_b.append(a)

    def get_parent(self, peer_id: str) -> Optional[str]:
        return self._parents.get(_require_clean_id(peer_id, "peer_id"))

    def get_children(self, peer_id: str) -> List[str]:
        return list(self._children.get(_require_clean_id(peer_id, "peer_id"), ()))

    def get_neighbors(self, peer_id: str) -> List[str]:
        clean = _require_clean_id(peer_id, "peer_id")
        out: List[str] = []
        seen = set()
        parent = self._parents.get(clean)
        if parent is not None:
            seen.add(parent)
            out.append(parent)
        for child in self._children.get(clean, ()):
            if child not in seen:
                seen.add(child)
                out.append(child)
        for nb in self._undirected.get(clean, ()):
            if nb not in seen:
                seen.add(nb)
                out.append(nb)
        return out

    def peer_ids(self) -> List[str]:
        return list(self._peers.keys())

    def get_peer_state(self, peer_id: str) -> Optional[PeerElevationState]:
        peer = self._peers.get(_require_clean_id(peer_id, "peer_id"))
        return None if peer is None else peer.snapshot()

    def get_boost_bps(self, peer_id: str) -> int:
        peer = self._peers.get(_require_clean_id(peer_id, "peer_id"))
        return 0 if peer is None else peer.audit_boost_bps

    def get_audit_rate_bps(self, peer_id: str) -> int:
        peer = self._peers.get(_require_clean_id(peer_id, "peer_id"))
        return self.base_audit_rate_bps if peer is None else peer.effective_audit_rate_bps()

    def compute_bidirectional_elevation(
        self,
        origin_id: str,
        initial_boost_bps: Optional[int] = None,
    ) -> List[ElevationTarget]:
        origin = _require_clean_id(origin_id, "origin_id")
        boost_in = self.default_initial_boost_bps if initial_boost_bps is None else initial_boost_bps
        targets: List[ElevationTarget] = []
        visited = {origin}
        queue: deque[Tuple[str, int]] = deque([(origin, 0)])

        while queue:
            cur_id, cur_depth = queue.popleft()
            if cur_depth >= self.max_flag_depth:
                continue
            next_depth = cur_depth + 1
            boost_bps = compute_hop_boost_bps(boost_in, next_depth, self.max_flag_depth)
            if boost_bps <= 0:
                continue

            parent = self._parents.get(cur_id)
            if parent is not None and parent not in visited:
                visited.add(parent)
                targets.append(ElevationTarget(parent, next_depth, boost_bps))
                queue.append((parent, next_depth))
            for child in self._children.get(cur_id, ()):
                if child not in visited:
                    visited.add(child)
                    targets.append(ElevationTarget(child, next_depth, boost_bps))
                    queue.append((child, next_depth))
            for nb in self._undirected.get(cur_id, ()):
                if nb not in visited:
                    visited.add(nb)
                    targets.append(ElevationTarget(nb, next_depth, boost_bps))
                    queue.append((nb, next_depth))

        return targets

    def apply_elevation(
        self,
        origin_id: str,
        initial_boost_bps: Optional[int] = None,
    ) -> ElevationApplication:
        origin = _require_clean_id(origin_id, "origin_id")
        boost_in = self.default_initial_boost_bps if initial_boost_bps is None else initial_boost_bps
        _require_int(boost_in, "initial_boost_bps")
        if boost_in < 0:
            raise ValueError(
                f"kairos-collusion-elevation: initial_boost_bps must be non-negative (got {boost_in})"
            )
        origin_peer = self._ensure_peer(origin)
        origin_peer.slash_count += 1
        origin_peer.audit_boost_bps = _saturating_add_bps(origin_peer.audit_boost_bps, boost_in)

        targets = self.compute_bidirectional_elevation(origin, boost_in)
        for t in targets:
            peer = self._ensure_peer(t.peer_id)
            peer.audit_boost_bps = _saturating_add_bps(peer.audit_boost_bps, t.boost_bps)

        return ElevationApplication(
            origin_id=origin,
            initial_boost_bps=boost_in,
            origin_boost_bps_after=origin_peer.audit_boost_bps,
            origin_audit_rate_bps_after=origin_peer.effective_audit_rate_bps(),
            propagated_peers=len(targets),
            targets=tuple(targets),
        )

    def record_clean_audit(
        self,
        peer_id: str,
        decay_bps: Optional[int] = None,
    ) -> CleanDecayResult:
        clean = _require_clean_id(peer_id, "peer_id")
        decay = self.clean_decay_bps if decay_bps is None else _require_bps(decay_bps, "decay_bps", allow_zero=True)
        peer = self._peers.get(clean)
        if peer is None:
            raise KeyError(f'kairos-collusion-elevation: unknown peer "{clean}"')
        prev = peer.audit_boost_bps
        nxt = max(0, prev - decay)
        peer.audit_boost_bps = nxt
        peer.clean_audit_count += 1
        return CleanDecayResult(
            peer_id=clean,
            previous_boost_bps=prev,
            decay_applied_bps=prev - nxt,
            audit_boost_bps_after=nxt,
            effective_audit_rate_bps_after=peer.effective_audit_rate_bps(),
        )


def format_targets(targets: Tuple[ElevationTarget, ...] | List[ElevationTarget]) -> str:
    return ",".join(f"{t.peer_id}:{t.depth}:{t.boost_bps}" for t in targets)


def run_canonical_conformance() -> dict:
    # 1. 8-node bidirectional invitation chain (n0..n7)
    chain = CollusionAuditGraph(max_flag_depth=DEFAULT_MAX_FLAG_DEPTH)
    for i in range(7):
        chain.add_invite(f"n{i}", f"n{i + 1}")
    chain_res = chain.apply_elevation("n3", DEFAULT_INITIAL_BOOST_BPS)
    chain_order = format_targets(chain_res.targets)
    assert chain_res.propagated_peers == 6
    assert chain_order == "n2:1:1250,n4:1:1250,n1:2:625,n5:2:625,n0:3:312,n6:3:312"
    assert chain.get_boost_bps("n7") == 0

    # 2. Cartel subtree
    cartel = CollusionAuditGraph(max_flag_depth=DEFAULT_MAX_FLAG_DEPTH)
    cartel.add_invite("root", "lt-a")
    cartel.add_invite("root", "lt-b")
    cartel.add_invite("lt-a", "leaf-a1")
    cartel.add_invite("lt-a", "leaf-a2")
    cartel.add_invite("lt-b", "leaf-b1")
    cartel.add_invite("leaf-a1", "sub-a1")
    cartel.add_invite("sub-a1", "deep-a1")
    cartel.add_invite("leaf-b1", "far-b1")
    cartel_res = cartel.apply_elevation("leaf-a1", DEFAULT_INITIAL_BOOST_BPS)
    cartel_order = format_targets(cartel_res.targets)
    assert cartel_res.propagated_peers == 6
    assert cartel.get_boost_bps("leaf-b1") == 0

    # 3. Shift-wrap immunity on 37-node deep chain (d0..d36, maxFlagDepth=40, initialBoost=0x40000000)
    deep = CollusionAuditGraph(max_flag_depth=40)
    for i in range(36):
        deep.add_invite(f"d{i}", f"d{i + 1}")
    deep_targets = deep.compute_bidirectional_elevation("d0", 0x40000000)
    assert len(deep_targets) == 30
    assert deep_targets[-1].depth == 30 and deep_targets[-1].boost_bps == 1

    # 4. Cycle-safe general undirected graph
    cycle = CollusionAuditGraph(max_flag_depth=DEFAULT_MAX_FLAG_DEPTH)
    for a, b in [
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
    ]:
        cycle.add_edge(a, b)
    cycle_res = cycle.apply_elevation("c0", DEFAULT_INITIAL_BOOST_BPS)
    cycle_order = format_targets(cycle_res.targets)
    assert cycle_res.propagated_peers == 5
    assert cycle.get_boost_bps("c6") == 0

    # 5. Saturation at 10,000 bps and clean audit decay (-250 bps) with 0 floor
    sat = CollusionAuditGraph(
        max_flag_depth=DEFAULT_MAX_FLAG_DEPTH,
        default_initial_boost_bps=DEFAULT_INITIAL_BOOST_BPS,
        clean_decay_bps=DEFAULT_CLEAN_DECAY_BPS,
        base_audit_rate_bps=800,
    )
    sat.add_invite("sat-origin", "sat-hop1")
    sat.add_invite("sat-hop1", "sat-hop2")
    for _ in range(5):
        sat.apply_elevation("sat-origin", DEFAULT_INITIAL_BOOST_BPS)
    sat_origin_boost_5 = sat.get_boost_bps("sat-origin")
    sat_origin_rate_5 = sat.get_audit_rate_bps("sat-origin")
    sat_hop1_boost_5 = sat.get_boost_bps("sat-hop1")
    sat_hop1_rate_5 = sat.get_audit_rate_bps("sat-hop1")
    sat_hop2_boost_5 = sat.get_boost_bps("sat-hop2")
    assert sat_origin_boost_5 == BPS_DENOMINATOR

    d1 = sat.record_clean_audit("sat-origin")
    for _ in range(3):
        sat.record_clean_audit("sat-origin")
    sat_origin_boost_d4 = sat.get_boost_bps("sat-origin")
    sat_origin_rate_d4 = sat.get_audit_rate_bps("sat-origin")

    for _ in range(12):
        sat.record_clean_audit("sat-hop2")
    sat_hop2_boost_12 = sat.get_boost_bps("sat-hop2")
    d13 = sat.record_clean_audit("sat-hop2")
    assert d13.audit_boost_bps_after == 0 and d13.effective_audit_rate_bps_after == 800

    # 6. Edge-case & guard checks
    assert compute_hop_boost_bps(2_500, 0, 3) == 0
    assert compute_hop_boost_bps(2_500, 4, 3) == 0
    assert compute_hop_boost_bps(0, 1, 3) == 0
    assert compute_hop_boost_bps(-2_500, 1, 3) == 0
    assert compute_hop_boost_bps(1, 1, 3) == 0
    assert compute_hop_boost_bps(3, 1, 3) == 1 and compute_hop_boost_bps(3, 2, 3) == 0

    guards = CollusionAuditGraph()
    for fn in [
        lambda: guards.add_invite("self", "self"),
        lambda: guards.add_edge("self", "self"),
    ]:
        try:
            fn()
        except ValueError:
            pass
        else:
            raise AssertionError("expected ValueError")
    guards.add_invite("p1", "c1")
    for fn in [
        lambda: guards.add_invite("p2", "c1"),
        lambda: guards.add_peer("bad|id"),
        lambda: guards.add_peer("bad\x00id"),
        lambda: guards.add_peer("   "),
        lambda: guards.add_peer("x" * (MAX_PEER_ID_LEN + 1)),
        lambda: guards.add_peer("😀" * 33),
        lambda: guards.record_clean_audit("unknown-peer"),
    ]:
        try:
            fn()
        except (ValueError, KeyError):
            pass
        else:
            raise AssertionError("expected exception")
    guards.add_peer("😀" * 32)
    assert guards.compute_bidirectional_elevation("isolated-peer", 2_500) == []

    return {
        "chain_propagated": chain_res.propagated_peers,
        "chain_order": chain_order,
        "chain_origin_boost": chain_res.origin_boost_bps_after,
        "chain_origin_rate": chain_res.origin_audit_rate_bps_after,
        "chain_hop1_anc_boost": chain.get_boost_bps("n2"),
        "chain_hop1_desc_boost": chain.get_boost_bps("n4"),
        "chain_hop2_anc_boost": chain.get_boost_bps("n1"),
        "chain_hop2_desc_boost": chain.get_boost_bps("n5"),
        "chain_hop3_anc_boost": chain.get_boost_bps("n0"),
        "chain_hop3_desc_boost": chain.get_boost_bps("n6"),
        "chain_hop4_boost": chain.get_boost_bps("n7"),
        "chain_hop4_rate": chain.get_audit_rate_bps("n7"),
        "cartel_propagated": cartel_res.propagated_peers,
        "cartel_order": cartel_order,
        "cartel_sibling_boost": cartel.get_boost_bps("leaf-a2"),
        "cartel_uncle_boost": cartel.get_boost_bps("lt-b"),
        "cartel_cousin_hop4_boost": cartel.get_boost_bps("leaf-b1"),
        "deep_targets_count": len(deep_targets),
        "deep_first_boost": deep_targets[0].boost_bps,
        "deep_last_depth": deep_targets[-1].depth,
        "deep_last_boost": deep_targets[-1].boost_bps,
        "deep_hop31_direct": compute_hop_boost_bps(0x40000000, 31, 40),
        "deep_hop32_direct": compute_hop_boost_bps(0x40000000, 32, 40),
        "deep_hop33_direct": compute_hop_boost_bps(0x40000000, 33, 40),
        "deep_hop40_direct": compute_hop_boost_bps(0x40000000, 40, 40),
        "cycle_propagated": cycle_res.propagated_peers,
        "cycle_order": cycle_order,
        "cycle_c4_boost": cycle.get_boost_bps("c4"),
        "cycle_c6_hop4_boost": cycle.get_boost_bps("c6"),
        "sat_origin_boost_after_5": sat_origin_boost_5,
        "sat_origin_rate_after_5": sat_origin_rate_5,
        "sat_hop1_boost_after_5": sat_hop1_boost_5,
        "sat_hop1_rate_after_5": sat_hop1_rate_5,
        "sat_hop2_boost_after_5": sat_hop2_boost_5,
        "sat_origin_boost_decay1": d1.audit_boost_bps_after,
        "sat_origin_rate_decay1": d1.effective_audit_rate_bps_after,
        "sat_origin_boost_decay4": sat_origin_boost_d4,
        "sat_origin_rate_decay4": sat_origin_rate_d4,
        "sat_hop2_boost_after_12": sat_hop2_boost_12,
        "sat_hop2_boost_after_13": d13.audit_boost_bps_after,
        "sat_hop2_rate_after_13": d13.effective_audit_rate_bps_after,
        "guard_checks_ok": True,
    }


if __name__ == "__main__":
    sys.stdout.write(json.dumps(run_canonical_conformance(), separators=(",", ":")) + "\n")
