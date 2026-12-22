# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Kairos Collusion Elevation Contributors
"""Zero-dependency unittest suite for kairos_collusion_elevation."""

from __future__ import annotations

import unittest

from kairos_collusion_elevation import (
    BPS_DENOMINATOR,
    DEFAULT_BASE_AUDIT_RATE_BPS,
    DEFAULT_CLEAN_DECAY_BPS,
    DEFAULT_INITIAL_BOOST_BPS,
    DEFAULT_MAX_FLAG_DEPTH,
    MAX_PEER_ID_LEN,
    CollusionAuditGraph,
    compute_hop_boost_bps,
    format_targets,
    run_canonical_conformance,
)


class TestKairosCollusionElevation(unittest.TestCase):
    def test_eight_node_bidirectional_chain(self) -> None:
        g = CollusionAuditGraph()
        for i in range(7):
            g.add_invite(f"n{i}", f"n{i + 1}")
        res = g.apply_elevation("n3", DEFAULT_INITIAL_BOOST_BPS)
        self.assertEqual(res.propagated_peers, 6)
        self.assertEqual(
            format_targets(res.targets),
            "n2:1:1250,n4:1:1250,n1:2:625,n5:2:625,n0:3:312,n6:3:312",
        )
        self.assertEqual(g.get_boost_bps("n2"), 1_250)
        self.assertEqual(g.get_boost_bps("n4"), 1_250)
        self.assertEqual(g.get_boost_bps("n1"), 625)
        self.assertEqual(g.get_boost_bps("n5"), 625)
        self.assertEqual(g.get_boost_bps("n0"), 312)
        self.assertEqual(g.get_boost_bps("n6"), 312)
        self.assertEqual(g.get_boost_bps("n7"), 0)
        self.assertEqual(g.get_audit_rate_bps("n7"), DEFAULT_BASE_AUDIT_RATE_BPS)

    def test_shift_wrap_immunity_deep_chain(self) -> None:
        deep = CollusionAuditGraph(max_flag_depth=40)
        for i in range(36):
            deep.add_invite(f"d{i}", f"d{i + 1}")
        targets = deep.compute_bidirectional_elevation("d0", 0x40000000)
        self.assertEqual(len(targets), 30)
        self.assertEqual(targets[0].boost_bps, 0x20000000)
        self.assertEqual(targets[-1].depth, 30)
        self.assertEqual(targets[-1].boost_bps, 1)
        for d in (31, 32, 33, 40):
            self.assertEqual(compute_hop_boost_bps(0x40000000, d, 40), 0)

    def test_cycle_safe_undirected_graph(self) -> None:
        g = CollusionAuditGraph(max_flag_depth=DEFAULT_MAX_FLAG_DEPTH)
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
            g.add_edge(a, b)
        res = g.apply_elevation("c0", 2_500)
        self.assertEqual(res.propagated_peers, 5)
        self.assertEqual(
            format_targets(res.targets),
            "c1:1:1250,c2:1:1250,c3:2:625,c4:2:625,c5:3:312",
        )
        self.assertEqual(g.get_boost_bps("c4"), 625)
        self.assertEqual(g.get_boost_bps("c6"), 0)

    def test_saturation_and_clean_decay(self) -> None:
        g = CollusionAuditGraph(clean_decay_bps=DEFAULT_CLEAN_DECAY_BPS, base_audit_rate_bps=800)
        g.add_invite("sat-origin", "sat-hop1")
        g.add_invite("sat-hop1", "sat-hop2")
        for _ in range(5):
            g.apply_elevation("sat-origin", 2_500)
        self.assertEqual(g.get_boost_bps("sat-origin"), BPS_DENOMINATOR)
        self.assertEqual(g.get_audit_rate_bps("sat-origin"), BPS_DENOMINATOR)
        d1 = g.record_clean_audit("sat-origin")
        self.assertEqual(d1.audit_boost_bps_after, 9_750)
        self.assertEqual(d1.effective_audit_rate_bps_after, BPS_DENOMINATOR)
        for _ in range(13):
            g.record_clean_audit("sat-hop2")
        self.assertEqual(g.get_boost_bps("sat-hop2"), 0)
        self.assertEqual(g.get_audit_rate_bps("sat-hop2"), 800)

    def test_input_hygiene_and_bool_rejection(self) -> None:
        g = CollusionAuditGraph()
        with self.assertRaises(TypeError):
            CollusionAuditGraph(max_flag_depth=True)  # type: ignore[arg-type]
        self.assertEqual(compute_hop_boost_bps(True, 1), 0)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            g.add_invite("self", "self")
        with self.assertRaises(ValueError):
            g.add_peer("bad|id")
        with self.assertRaises(ValueError):
            g.add_peer("bad\x00id")
        with self.assertRaises(ValueError):
            g.add_peer("x" * (MAX_PEER_ID_LEN + 1))
        g.add_peer("😀" * 32)
        with self.assertRaises(ValueError):
            g.add_peer("😀" * 33)

    def test_canonical_conformance_vector(self) -> None:
        out = run_canonical_conformance()
        self.assertEqual(out["chain_propagated"], 6)
        self.assertEqual(out["deep_targets_count"], 30)
        self.assertTrue(out["guard_checks_ok"])


if __name__ == "__main__":
    unittest.main()
