/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 Kairos Collusion Elevation Contributors
 */
package org.kairos.elevation;

import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * Kairos Collusion Elevation v1.0.0 — Zero-Dependency Java 21 Reference Implementation.
 *
 * <p>Implements 3-hop bidirectional depth-decaying graph collusion audit elevation
 * ({@code 50% / 25% / 12.5%}), strict hop-4 containment, {@code nextDepth >= 31 -> 0}
 * shift-wrap immunity, cycle-safe deterministic shortest-path BFS across invitation trees
 * and general undirected graphs, {@code 10,000 bps} audit-rate saturation, and
 * {@code -250 bps} clean-audit decay.
 */
public final class KairosCollusionElevation {
    /** 100.00% expressed in basis points (saturation ceiling). */
    public static final int BPS_DENOMINATOR = 10_000;

    /** Default bidirectional BFS containment horizon (hop 4 == 0). */
    public static final int DEFAULT_MAX_FLAG_DEPTH = 3;

    /** Default initial slash boost in basis points (+25.00%). */
    public static final int DEFAULT_INITIAL_BOOST_BPS = 2_500;

    /** Default per-clean-audit boost decay in basis points (-2.50%). */
    public static final int DEFAULT_CLEAN_DECAY_BPS = 250;

    /** Default graduated peer baseline audit rate in basis points (8.00%). */
    public static final int DEFAULT_BASE_AUDIT_RATE_BPS = 800;

    /** Maximum trimmed peer identifier length in UTF-8 bytes. */
    public static final int MAX_PEER_ID_LEN = 128;

    private KairosCollusionElevation() {}

    /** One peer elevated by bidirectional BFS propagation. */
    public record ElevationTarget(String peerId, int depth, int boostBps) {}

    /** Immutable snapshot of a peer's audit elevation state. */
    public record PeerElevationState(
        String peerId,
        int baseAuditRateBps,
        int auditBoostBps,
        int effectiveAuditRateBps,
        long slashCount,
        long cleanAuditCount
    ) {}

    /** Outcome of applying a slash elevation event at {@code originId}. */
    public record ElevationApplication(
        String originId,
        int initialBoostBps,
        int originBoostBpsAfter,
        int originAuditRateBpsAfter,
        int propagatedPeers,
        List<ElevationTarget> targets
    ) {}

    /** Outcome of recording a clean audit decay step for a peer. */
    public record CleanDecayResult(
        String peerId,
        int previousBoostBps,
        int decayAppliedBps,
        int auditBoostBpsAfter,
        int effectiveAuditRateBpsAfter
    ) {}

    /**
     * Computes {@code floor(initialBoostBps / 2^depth)} for {@code 1 <= depth <= min(DEFAULT_MAX_FLAG_DEPTH, 30)},
     * returning {@code 0} otherwise.
     */
    public static int computeHopBoostBps(int initialBoostBps, int depth) {
        return computeHopBoostBps(initialBoostBps, depth, DEFAULT_MAX_FLAG_DEPTH);
    }

    /**
     * Computes {@code floor(initialBoostBps / 2^depth)} for {@code 1 <= depth <= min(maxFlagDepth, 30)},
     * returning {@code 0} otherwise.
     *
     * <p>The explicit {@code depth >= 31} guard unconditionally eliminates Java's modulo-32
     * shift-count wraparound ({@code x >> 32 == x >> 0}).
     */
    public static int computeHopBoostBps(int initialBoostBps, int depth, int maxFlagDepth) {
        if (initialBoostBps <= 0 || maxFlagDepth <= 0 || depth < 1 || depth > maxFlagDepth || depth >= 31) {
            return 0;
        }
        return initialBoostBps >> depth;
    }

    private static boolean isAsciiWhitespace(char c) {
        return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\u000B';
    }

    static String trimAsciiWhitespace(String value) {
        int start = 0;
        int end = value.length();
        while (start < end && isAsciiWhitespace(value.charAt(start))) {
            start++;
        }
        while (end > start && isAsciiWhitespace(value.charAt(end - 1))) {
            end--;
        }
        return (start == 0 && end == value.length()) ? value : value.substring(start, end);
    }

    static String requireCleanId(String value, String label) {
        if (value == null) {
            throw new IllegalArgumentException("kairos-collusion-elevation: null " + label);
        }
        if (value.indexOf('|') >= 0 || value.indexOf('\0') >= 0) {
            throw new IllegalArgumentException(
                "kairos-collusion-elevation: " + label + " must not contain '|' delimiter or NUL");
        }
        String trimmed = trimAsciiWhitespace(value);
        if (trimmed.isEmpty()) {
            throw new IllegalArgumentException("kairos-collusion-elevation: empty " + label);
        }
        if (trimmed.getBytes(StandardCharsets.UTF_8).length > MAX_PEER_ID_LEN) {
            throw new IllegalArgumentException(
                "kairos-collusion-elevation: " + label + " exceeds " + MAX_PEER_ID_LEN + " UTF-8 bytes");
        }
        return trimmed;
    }

    private static int requireBps(int value, String label, boolean allowZero) {
        int min = allowZero ? 0 : 1;
        if (value < min || value > BPS_DENOMINATOR) {
            throw new IllegalArgumentException(
                "kairos-collusion-elevation: " + label + " must be in [" + min + ", " + BPS_DENOMINATOR
                    + "] (got " + value + ")");
        }
        return value;
    }

    private static int saturatingAddBps(int currentBps, int deltaBps) {
        if (deltaBps <= 0) {
            return currentBps;
        }
        int headroom = BPS_DENOMINATOR - currentBps;
        if (deltaBps >= headroom) {
            return BPS_DENOMINATOR;
        }
        return currentBps + deltaBps;
    }

    /**
     * 3-hop bidirectional depth-decaying graph collusion audit elevation controller.
     */
    public static final class CollusionAuditGraph {
        private final int maxFlagDepth;
        private final int defaultInitialBoostBps;
        private final int cleanDecayBps;
        private final int baseAuditRateBps;

        private final Map<String, String> parents = new HashMap<>();
        private final Map<String, List<String>> children = new HashMap<>();
        private final Map<String, List<String>> undirected = new HashMap<>();
        private final Map<String, MutablePeer> peers = new LinkedHashMap<>();

        private static final class MutablePeer {
            final String peerId;
            int baseAuditRateBps;
            int auditBoostBps;
            long slashCount;
            long cleanAuditCount;

            MutablePeer(String peerId, int baseAuditRateBps) {
                this.peerId = peerId;
                this.baseAuditRateBps = baseAuditRateBps;
            }

            int effectiveAuditRateBps() {
                return Math.min(BPS_DENOMINATOR, baseAuditRateBps + auditBoostBps);
            }

            PeerElevationState snapshot() {
                return new PeerElevationState(
                    peerId,
                    baseAuditRateBps,
                    auditBoostBps,
                    effectiveAuditRateBps(),
                    slashCount,
                    cleanAuditCount
                );
            }
        }

        public CollusionAuditGraph() {
            this(DEFAULT_MAX_FLAG_DEPTH, DEFAULT_INITIAL_BOOST_BPS, DEFAULT_CLEAN_DECAY_BPS, DEFAULT_BASE_AUDIT_RATE_BPS);
        }

        public CollusionAuditGraph(int maxFlagDepth) {
            this(maxFlagDepth, DEFAULT_INITIAL_BOOST_BPS, DEFAULT_CLEAN_DECAY_BPS, DEFAULT_BASE_AUDIT_RATE_BPS);
        }

        public CollusionAuditGraph(
            int maxFlagDepth,
            int defaultInitialBoostBps,
            int cleanDecayBps,
            int baseAuditRateBps
        ) {
            if (maxFlagDepth <= 0) {
                throw new IllegalArgumentException(
                    "kairos-collusion-elevation: maxFlagDepth must be positive (got " + maxFlagDepth + ")");
            }
            this.maxFlagDepth = maxFlagDepth;
            this.defaultInitialBoostBps = requireBps(defaultInitialBoostBps, "defaultInitialBoostBps", false);
            this.cleanDecayBps = requireBps(cleanDecayBps, "cleanDecayBps", false);
            this.baseAuditRateBps = requireBps(baseAuditRateBps, "baseAuditRateBps", true);
        }

        public int maxFlagDepth() { return maxFlagDepth; }
        public int defaultInitialBoostBps() { return defaultInitialBoostBps; }
        public int cleanDecayBps() { return cleanDecayBps; }
        public int baseAuditRateBps() { return baseAuditRateBps; }

        private MutablePeer ensurePeer(String cleanId, Integer customBaseRateBps) {
            MutablePeer st = peers.get(cleanId);
            if (st == null) {
                int base = customBaseRateBps == null
                    ? baseAuditRateBps
                    : requireBps(customBaseRateBps, "baseAuditRateBps", true);
                st = new MutablePeer(cleanId, base);
                peers.put(cleanId, st);
            } else if (customBaseRateBps != null) {
                st.baseAuditRateBps = requireBps(customBaseRateBps, "baseAuditRateBps", true);
            }
            return st;
        }

        public PeerElevationState addPeer(String peerId) {
            String id = requireCleanId(peerId, "peerId");
            return ensurePeer(id, null).snapshot();
        }

        public PeerElevationState addPeer(String peerId, int customBaseRateBps) {
            String id = requireCleanId(peerId, "peerId");
            return ensurePeer(id, customBaseRateBps).snapshot();
        }

        public void addInvite(String inviterId, String inviteeId) {
            String inviter = requireCleanId(inviterId, "inviterId");
            String invitee = requireCleanId(inviteeId, "inviteeId");
            if (inviter.equals(invitee)) {
                throw new IllegalArgumentException("kairos-collusion-elevation: peer cannot invite itself");
            }
            if (parents.containsKey(invitee)) {
                throw new IllegalArgumentException(
                    "kairos-collusion-elevation: invite parent already exists for \"" + invitee + "\"");
            }
            ensurePeer(inviter, null);
            ensurePeer(invitee, null);
            parents.put(invitee, inviter);
            children.computeIfAbsent(inviter, k -> new ArrayList<>()).add(invitee);
        }

        public void addEdge(String peerA, String peerB) {
            String a = requireCleanId(peerA, "peerA");
            String b = requireCleanId(peerB, "peerB");
            if (a.equals(b)) {
                throw new IllegalArgumentException("kairos-collusion-elevation: self-loop edges are not allowed");
            }
            ensurePeer(a, null);
            ensurePeer(b, null);
            appendUndirected(a, b);
            appendUndirected(b, a);
        }

        private void appendUndirected(String from, String to) {
            List<String> list = undirected.computeIfAbsent(from, k -> new ArrayList<>());
            if (!list.contains(to)) {
                list.add(to);
            }
        }

        public Optional<String> getParent(String peerId) {
            String id = requireCleanId(peerId, "peerId");
            return Optional.ofNullable(parents.get(id));
        }

        public List<String> getChildren(String peerId) {
            String id = requireCleanId(peerId, "peerId");
            List<String> kids = children.get(id);
            return kids == null ? List.of() : Collections.unmodifiableList(new ArrayList<>(kids));
        }

        public List<String> getNeighbors(String peerId) {
            String id = requireCleanId(peerId, "peerId");
            Set<String> ordered = new LinkedHashSet<>();
            String parent = parents.get(id);
            if (parent != null) {
                ordered.add(parent);
            }
            List<String> kids = children.get(id);
            if (kids != null) {
                ordered.addAll(kids);
            }
            List<String> undir = undirected.get(id);
            if (undir != null) {
                ordered.addAll(undir);
            }
            return List.copyOf(ordered);
        }

        public List<String> peerIds() {
            return List.copyOf(peers.keySet());
        }

        public int peerCount() {
            return peers.size();
        }

        public Optional<PeerElevationState> getPeerState(String peerId) {
            String id = requireCleanId(peerId, "peerId");
            MutablePeer st = peers.get(id);
            return st == null ? Optional.empty() : Optional.of(st.snapshot());
        }

        public int getBoostBps(String peerId) {
            String id = requireCleanId(peerId, "peerId");
            MutablePeer st = peers.get(id);
            return st == null ? 0 : st.auditBoostBps;
        }

        public int getAuditRateBps(String peerId) {
            String id = requireCleanId(peerId, "peerId");
            MutablePeer st = peers.get(id);
            return st == null ? baseAuditRateBps : st.effectiveAuditRateBps();
        }

        public List<ElevationTarget> computeBidirectionalElevation(String originId) {
            return computeBidirectionalElevation(originId, defaultInitialBoostBps);
        }

        public List<ElevationTarget> computeBidirectionalElevation(String originId, int initialBoostBps) {
            String origin = requireCleanId(originId, "originId");
            record Hop(String id, int depth) {}
            List<ElevationTarget> targets = new ArrayList<>();
            Set<String> visited = new HashSet<>();
            visited.add(origin);
            Deque<Hop> queue = new ArrayDeque<>();
            queue.addLast(new Hop(origin, 0));

            while (!queue.isEmpty()) {
                Hop cur = queue.removeFirst();
                if (cur.depth() >= maxFlagDepth) {
                    continue;
                }
                int nextDepth = cur.depth() + 1;
                int boostBps = computeHopBoostBps(initialBoostBps, nextDepth, maxFlagDepth);
                if (boostBps <= 0) {
                    continue;
                }

                String parent = parents.get(cur.id());
                if (parent != null && visited.add(parent)) {
                    targets.add(new ElevationTarget(parent, nextDepth, boostBps));
                    queue.addLast(new Hop(parent, nextDepth));
                }
                List<String> kids = children.get(cur.id());
                if (kids != null) {
                    for (String child : kids) {
                        if (visited.add(child)) {
                            targets.add(new ElevationTarget(child, nextDepth, boostBps));
                            queue.addLast(new Hop(child, nextDepth));
                        }
                    }
                }
                List<String> undir = undirected.get(cur.id());
                if (undir != null) {
                    for (String nb : undir) {
                        if (visited.add(nb)) {
                            targets.add(new ElevationTarget(nb, nextDepth, boostBps));
                            queue.addLast(new Hop(nb, nextDepth));
                        }
                    }
                }
            }
            return Collections.unmodifiableList(targets);
        }

        public ElevationApplication applyElevation(String originId) {
            return applyElevation(originId, defaultInitialBoostBps);
        }

        public ElevationApplication applyElevation(String originId, int initialBoostBps) {
            String origin = requireCleanId(originId, "originId");
            if (initialBoostBps < 0) {
                throw new IllegalArgumentException(
                    "kairos-collusion-elevation: initialBoostBps must be non-negative (got " + initialBoostBps + ")");
            }
            MutablePeer originPeer = ensurePeer(origin, null);
            originPeer.slashCount += 1L;
            originPeer.auditBoostBps = saturatingAddBps(originPeer.auditBoostBps, initialBoostBps);

            List<ElevationTarget> targets = computeBidirectionalElevation(origin, initialBoostBps);
            for (ElevationTarget target : targets) {
                MutablePeer peer = ensurePeer(target.peerId(), null);
                peer.auditBoostBps = saturatingAddBps(peer.auditBoostBps, target.boostBps());
            }

            return new ElevationApplication(
                origin,
                initialBoostBps,
                originPeer.auditBoostBps,
                originPeer.effectiveAuditRateBps(),
                targets.size(),
                targets
            );
        }

        public CleanDecayResult recordCleanAudit(String peerId) {
            return recordCleanAudit(peerId, cleanDecayBps);
        }

        public CleanDecayResult recordCleanAudit(String peerId, int decayBps) {
            String id = requireCleanId(peerId, "peerId");
            requireBps(decayBps, "decayBps", true);
            MutablePeer peer = peers.get(id);
            if (peer == null) {
                throw new IllegalArgumentException("kairos-collusion-elevation: unknown peer \"" + id + "\"");
            }
            int prev = peer.auditBoostBps;
            int next = Math.max(0, prev - decayBps);
            peer.auditBoostBps = next;
            peer.cleanAuditCount += 1L;
            return new CleanDecayResult(id, prev, prev - next, next, peer.effectiveAuditRateBps());
        }
    }

    // ------------------------------------------------------------------------
    // Built-in Canonical Conformance Suite & JSON Emitter
    // ------------------------------------------------------------------------

    private static void must(boolean cond, String msg) {
        if (!cond) {
            throw new AssertionError("CONFORMANCE ASSERTION FAILED: " + msg);
        }
    }

    private static void mustThrow(Runnable action, String msg) {
        try {
            action.run();
        } catch (RuntimeException expected) {
            return;
        }
        throw new AssertionError("EXPECTED EXCEPTION NOT THROWN: " + msg);
    }

    private static String formatTargets(List<ElevationTarget> targets) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < targets.size(); i++) {
            if (i > 0) {
                sb.append(',');
            }
            ElevationTarget t = targets.get(i);
            sb.append(t.peerId()).append(':').append(t.depth()).append(':').append(t.boostBps());
        }
        return sb.toString();
    }

    public static String runCanonicalConformanceJson() {
        // 1. 8-node bidirectional invitation chain (n0..n7)
        CollusionAuditGraph chain = new CollusionAuditGraph(DEFAULT_MAX_FLAG_DEPTH);
        for (int i = 0; i < 7; i++) {
            chain.addInvite("n" + i, "n" + (i + 1));
        }
        ElevationApplication chainRes = chain.applyElevation("n3", DEFAULT_INITIAL_BOOST_BPS);
        String chainOrder = formatTargets(chainRes.targets());
        must(chainRes.propagatedPeers() == 6, "chain_propagated == 6");
        must(chainOrder.equals("n2:1:1250,n4:1:1250,n1:2:625,n5:2:625,n0:3:312,n6:3:312"), "chain_order");
        must(chain.getBoostBps("n7") == 0, "hop-4 containment");

        // 2. Cartel subtree
        CollusionAuditGraph cartel = new CollusionAuditGraph(DEFAULT_MAX_FLAG_DEPTH);
        cartel.addInvite("root", "lt-a");
        cartel.addInvite("root", "lt-b");
        cartel.addInvite("lt-a", "leaf-a1");
        cartel.addInvite("lt-a", "leaf-a2");
        cartel.addInvite("lt-b", "leaf-b1");
        cartel.addInvite("leaf-a1", "sub-a1");
        cartel.addInvite("sub-a1", "deep-a1");
        cartel.addInvite("leaf-b1", "far-b1");
        ElevationApplication cartelRes = cartel.applyElevation("leaf-a1", DEFAULT_INITIAL_BOOST_BPS);
        String cartelOrder = formatTargets(cartelRes.targets());
        must(cartelRes.propagatedPeers() == 6, "cartel_propagated == 6");
        must(cartel.getBoostBps("leaf-b1") == 0, "cousin hop-4 containment");

        // 3. Shift-wrap immunity on 37-node deep chain (d0..d36, maxFlagDepth=40, initialBoost=0x40000000)
        CollusionAuditGraph deep = new CollusionAuditGraph(40);
        for (int i = 0; i < 36; i++) {
            deep.addInvite("d" + i, "d" + (i + 1));
        }
        List<ElevationTarget> deepTargets = deep.computeBidirectionalElevation("d0", 0x4000_0000);
        must(deepTargets.size() == 30, "deep chain stops cleanly at depth 30");
        must(deepTargets.get(29).depth() == 30 && deepTargets.get(29).boostBps() == 1, "depth 30 boost == 1");

        // 4. Cycle-safe general undirected graph
        CollusionAuditGraph cycle = new CollusionAuditGraph(DEFAULT_MAX_FLAG_DEPTH);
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
        ElevationApplication cycleRes = cycle.applyElevation("c0", DEFAULT_INITIAL_BOOST_BPS);
        String cycleOrder = formatTargets(cycleRes.targets());
        must(cycleRes.propagatedPeers() == 5, "cycle_propagated == 5");
        must(cycle.getBoostBps("c6") == 0, "cycle hop-4 containment");

        // 5. Saturation at 10,000 bps and clean audit decay (-250 bps) with 0 floor
        CollusionAuditGraph sat = new CollusionAuditGraph(
            DEFAULT_MAX_FLAG_DEPTH, DEFAULT_INITIAL_BOOST_BPS, DEFAULT_CLEAN_DECAY_BPS, 800);
        sat.addInvite("sat-origin", "sat-hop1");
        sat.addInvite("sat-hop1", "sat-hop2");
        for (int i = 0; i < 5; i++) {
            sat.applyElevation("sat-origin", DEFAULT_INITIAL_BOOST_BPS);
        }
        int satOriginBoostAfter5 = sat.getBoostBps("sat-origin");
        int satOriginRateAfter5 = sat.getAuditRateBps("sat-origin");
        int satHop1BoostAfter5 = sat.getBoostBps("sat-hop1");
        int satHop1RateAfter5 = sat.getAuditRateBps("sat-hop1");
        int satHop2BoostAfter5 = sat.getBoostBps("sat-hop2");
        must(satOriginBoostAfter5 == BPS_DENOMINATOR, "origin saturates at 10,000 bps");

        CleanDecayResult d1 = sat.recordCleanAudit("sat-origin");
        for (int i = 0; i < 3; i++) {
            sat.recordCleanAudit("sat-origin");
        }
        int satOriginBoostDecay4 = sat.getBoostBps("sat-origin");
        int satOriginRateDecay4 = sat.getAuditRateBps("sat-origin");

        for (int i = 0; i < 12; i++) {
            sat.recordCleanAudit("sat-hop2");
        }
        int satHop2BoostAfter12 = sat.getBoostBps("sat-hop2");
        CleanDecayResult d13 = sat.recordCleanAudit("sat-hop2");
        must(d13.auditBoostBpsAfter() == 0 && d13.effectiveAuditRateBpsAfter() == 800, "decay floor 0");

        // 6. Edge-case & guard checks
        must(computeHopBoostBps(2_500, 0, 3) == 0, "depth 0 -> 0");
        must(computeHopBoostBps(2_500, 4, 3) == 0, "depth 4 -> 0");
        must(computeHopBoostBps(0, 1, 3) == 0, "zero boost -> 0");
        must(computeHopBoostBps(-2_500, 1, 3) == 0, "negative boost -> 0");
        must(computeHopBoostBps(1, 1, 3) == 0, "boost 1 hop 1 -> 0");
        must(computeHopBoostBps(3, 1, 3) == 1 && computeHopBoostBps(3, 2, 3) == 0, "boost 3 stops at hop 1");
        CollusionAuditGraph guards = new CollusionAuditGraph();
        mustThrow(() -> guards.addInvite("self", "self"), "self-invite rejected");
        mustThrow(() -> guards.addEdge("self", "self"), "self-edge rejected");
        guards.addInvite("p1", "c1");
        mustThrow(() -> guards.addInvite("p2", "c1"), "duplicate parent rejected");
        mustThrow(() -> guards.addPeer("bad|id"), "pipe rejected");
        mustThrow(() -> guards.addPeer("bad\0id"), "NUL rejected");
        mustThrow(() -> guards.addPeer("   "), "blank rejected");
        mustThrow(() -> guards.addPeer("x".repeat(MAX_PEER_ID_LEN + 1)), "overlong rejected");
        String emoji32 = "\uD83D\uDE00".repeat(32);
        String emoji33 = "\uD83D\uDE00".repeat(33);
        guards.addPeer(emoji32);
        mustThrow(() -> guards.addPeer(emoji33), "132 UTF-8 bytes rejected");
        mustThrow(() -> guards.recordCleanAudit("unknown-peer"), "unknown peer decay rejected");
        must(guards.computeBidirectionalElevation("isolated-peer", 2_500).isEmpty(), "isolated peer -> []");

        return String.format(
            Locale.ROOT,
            "{\"chain_propagated\":%d,\"chain_order\":\"%s\",\"chain_origin_boost\":%d,\"chain_origin_rate\":%d,"
                + "\"chain_hop1_anc_boost\":%d,\"chain_hop1_desc_boost\":%d,\"chain_hop2_anc_boost\":%d,"
                + "\"chain_hop2_desc_boost\":%d,\"chain_hop3_anc_boost\":%d,\"chain_hop3_desc_boost\":%d,"
                + "\"chain_hop4_boost\":%d,\"chain_hop4_rate\":%d,\"cartel_propagated\":%d,"
                + "\"cartel_order\":\"%s\",\"cartel_sibling_boost\":%d,\"cartel_uncle_boost\":%d,"
                + "\"cartel_cousin_hop4_boost\":%d,\"deep_targets_count\":%d,\"deep_first_boost\":%d,"
                + "\"deep_last_depth\":%d,\"deep_last_boost\":%d,\"deep_hop31_direct\":%d,"
                + "\"deep_hop32_direct\":%d,\"deep_hop33_direct\":%d,\"deep_hop40_direct\":%d,"
                + "\"cycle_propagated\":%d,\"cycle_order\":\"%s\",\"cycle_c4_boost\":%d,"
                + "\"cycle_c6_hop4_boost\":%d,\"sat_origin_boost_after_5\":%d,\"sat_origin_rate_after_5\":%d,"
                + "\"sat_hop1_boost_after_5\":%d,\"sat_hop1_rate_after_5\":%d,\"sat_hop2_boost_after_5\":%d,"
                + "\"sat_origin_boost_decay1\":%d,\"sat_origin_rate_decay1\":%d,\"sat_origin_boost_decay4\":%d,"
                + "\"sat_origin_rate_decay4\":%d,\"sat_hop2_boost_after_12\":%d,\"sat_hop2_boost_after_13\":%d,"
                + "\"sat_hop2_rate_after_13\":%d,\"guard_checks_ok\":%b}",
            chainRes.propagatedPeers(),
            chainOrder,
            chainRes.originBoostBpsAfter(),
            chainRes.originAuditRateBpsAfter(),
            chain.getBoostBps("n2"),
            chain.getBoostBps("n4"),
            chain.getBoostBps("n1"),
            chain.getBoostBps("n5"),
            chain.getBoostBps("n0"),
            chain.getBoostBps("n6"),
            chain.getBoostBps("n7"),
            chain.getAuditRateBps("n7"),
            cartelRes.propagatedPeers(),
            cartelOrder,
            cartel.getBoostBps("leaf-a2"),
            cartel.getBoostBps("lt-b"),
            cartel.getBoostBps("leaf-b1"),
            deepTargets.size(),
            deepTargets.get(0).boostBps(),
            deepTargets.get(deepTargets.size() - 1).depth(),
            deepTargets.get(deepTargets.size() - 1).boostBps(),
            computeHopBoostBps(0x4000_0000, 31, 40),
            computeHopBoostBps(0x4000_0000, 32, 40),
            computeHopBoostBps(0x4000_0000, 33, 40),
            computeHopBoostBps(0x4000_0000, 40, 40),
            cycleRes.propagatedPeers(),
            cycleOrder,
            cycle.getBoostBps("c4"),
            cycle.getBoostBps("c6"),
            satOriginBoostAfter5,
            satOriginRateAfter5,
            satHop1BoostAfter5,
            satHop1RateAfter5,
            satHop2BoostAfter5,
            d1.auditBoostBpsAfter(),
            d1.effectiveAuditRateBpsAfter(),
            satOriginBoostDecay4,
            satOriginRateDecay4,
            satHop2BoostAfter12,
            d13.auditBoostBpsAfter(),
            d13.effectiveAuditRateBpsAfter(),
            true
        );
    }

    public static void main(String[] args) {
        System.out.println(runCanonicalConformanceJson());
    }
}
