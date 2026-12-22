// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Kairos Collusion Elevation Contributors
//
// Kairos Collusion Elevation v1.0.0 — Zero-Dependency ISO C++20 Reference Implementation.
// Builds cleanly with:
//   c++ -std=c++20 -O2 -Wall -Wextra -Werror -fsanitize=address,undefined

#include <algorithm>
#include <cstdint>
#include <deque>
#include <iostream>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace kairos::elevation {

inline constexpr int32_t BPS_DENOMINATOR = 10'000;
inline constexpr int32_t DEFAULT_MAX_FLAG_DEPTH = 3;
inline constexpr int32_t DEFAULT_INITIAL_BOOST_BPS = 2'500;
inline constexpr int32_t DEFAULT_CLEAN_DECAY_BPS = 250;
inline constexpr int32_t DEFAULT_BASE_AUDIT_RATE_BPS = 800;
inline constexpr std::size_t MAX_PEER_ID_LEN = 128;

struct ElevationTarget {
    std::string peer_id;
    int32_t depth;
    int32_t boost_bps;
};

struct PeerElevationState {
    std::string peer_id;
    int32_t base_audit_rate_bps;
    int32_t audit_boost_bps;
    int32_t effective_audit_rate_bps;
    uint64_t slash_count;
    uint64_t clean_audit_count;
};

struct ElevationApplication {
    std::string origin_id;
    int32_t initial_boost_bps;
    int32_t origin_boost_bps_after;
    int32_t origin_audit_rate_bps_after;
    std::size_t propagated_peers;
    std::vector<ElevationTarget> targets;
};

struct CleanDecayResult {
    std::string peer_id;
    int32_t previous_boost_bps;
    int32_t decay_applied_bps;
    int32_t audit_boost_bps_after;
    int32_t effective_audit_rate_bps_after;
};

inline constexpr int32_t compute_hop_boost_bps(
    int32_t initial_boost_bps,
    int32_t depth,
    int32_t max_flag_depth = DEFAULT_MAX_FLAG_DEPTH
) noexcept {
    if (initial_boost_bps <= 0 || max_flag_depth <= 0 || depth < 1 || depth > max_flag_depth || depth >= 31) {
        return 0;
    }
    return static_cast<int32_t>(static_cast<uint32_t>(initial_boost_bps) >> static_cast<uint32_t>(depth));
}

namespace detail {

inline bool is_ascii_ws(unsigned char c) noexcept {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v';
}

inline std::string require_clean_id(std::string_view raw, std::string_view label) {
    for (char ch : raw) {
        if (ch == '|' || ch == '\0') {
            throw std::invalid_argument(
                "kairos-collusion-elevation: " + std::string(label) + " must not contain '|' delimiter or NUL");
        }
    }
    std::size_t start = 0;
    std::size_t end = raw.size();
    while (start < end && is_ascii_ws(static_cast<unsigned char>(raw[start]))) {
        ++start;
    }
    while (end > start && is_ascii_ws(static_cast<unsigned char>(raw[end - 1]))) {
        --end;
    }
    std::string_view trimmed = raw.substr(start, end - start);
    if (trimmed.empty()) {
        throw std::invalid_argument("kairos-collusion-elevation: empty " + std::string(label));
    }
    if (trimmed.size() > MAX_PEER_ID_LEN) {
        throw std::invalid_argument(
            "kairos-collusion-elevation: " + std::string(label) + " exceeds 128 UTF-8 bytes");
    }
    return std::string(trimmed);
}

inline int32_t require_bps(int32_t value, std::string_view label, bool allow_zero) {
    int32_t min_v = allow_zero ? 0 : 1;
    if (value < min_v || value > BPS_DENOMINATOR) {
        throw std::invalid_argument(
            "kairos-collusion-elevation: " + std::string(label) + " out of range");
    }
    return value;
}

inline int32_t saturating_add_bps(int32_t current_bps, int32_t delta_bps) noexcept {
    if (delta_bps <= 0) {
        return current_bps;
    }
    int32_t headroom = BPS_DENOMINATOR - current_bps;
    if (delta_bps >= headroom) {
        return BPS_DENOMINATOR;
    }
    return current_bps + delta_bps;
}

}  // namespace detail

class CollusionAuditGraph {
public:
    explicit CollusionAuditGraph(
        int32_t max_flag_depth = DEFAULT_MAX_FLAG_DEPTH,
        int32_t default_initial_boost_bps = DEFAULT_INITIAL_BOOST_BPS,
        int32_t clean_decay_bps = DEFAULT_CLEAN_DECAY_BPS,
        int32_t base_audit_rate_bps = DEFAULT_BASE_AUDIT_RATE_BPS
    )
        : max_flag_depth_(max_flag_depth),
          default_initial_boost_bps_(detail::require_bps(default_initial_boost_bps, "defaultInitialBoostBps", false)),
          clean_decay_bps_(detail::require_bps(clean_decay_bps, "cleanDecayBps", false)),
          base_audit_rate_bps_(detail::require_bps(base_audit_rate_bps, "baseAuditRateBps", true)) {
        if (max_flag_depth_ <= 0) {
            throw std::invalid_argument("kairos-collusion-elevation: maxFlagDepth must be positive");
        }
    }

    int32_t max_flag_depth() const noexcept { return max_flag_depth_; }
    int32_t default_initial_boost_bps() const noexcept { return default_initial_boost_bps_; }
    int32_t clean_decay_bps() const noexcept { return clean_decay_bps_; }
    int32_t base_audit_rate_bps() const noexcept { return base_audit_rate_bps_; }

    PeerElevationState add_peer(std::string_view peer_id, std::optional<int32_t> custom_base_rate = std::nullopt) {
        std::string id = detail::require_clean_id(peer_id, "peerId");
        MutablePeer &peer = ensure_peer(id, custom_base_rate);
        return peer.snapshot();
    }

    void add_invite(std::string_view inviter_id, std::string_view invitee_id) {
        std::string inviter = detail::require_clean_id(inviter_id, "inviterId");
        std::string invitee = detail::require_clean_id(invitee_id, "inviteeId");
        if (inviter == invitee) {
            throw std::invalid_argument("kairos-collusion-elevation: peer cannot invite itself");
        }
        if (parents_.find(invitee) != parents_.end()) {
            throw std::invalid_argument("kairos-collusion-elevation: invite parent already exists");
        }
        ensure_peer(inviter, std::nullopt);
        ensure_peer(invitee, std::nullopt);
        parents_.emplace(invitee, inviter);
        children_[inviter].push_back(invitee);
    }

    void add_edge(std::string_view peer_a, std::string_view peer_b) {
        std::string a = detail::require_clean_id(peer_a, "peerA");
        std::string b = detail::require_clean_id(peer_b, "peerB");
        if (a == b) {
            throw std::invalid_argument("kairos-collusion-elevation: self-loop edges are not allowed");
        }
        ensure_peer(a, std::nullopt);
        ensure_peer(b, std::nullopt);
        append_undirected(a, b);
        append_undirected(b, a);
    }

    int32_t get_boost_bps(std::string_view peer_id) const {
        std::string id = detail::require_clean_id(peer_id, "peerId");
        auto it = peers_.find(id);
        return (it == peers_.end()) ? 0 : it->second.audit_boost_bps;
    }

    int32_t get_audit_rate_bps(std::string_view peer_id) const {
        std::string id = detail::require_clean_id(peer_id, "peerId");
        auto it = peers_.find(id);
        return (it == peers_.end()) ? base_audit_rate_bps_ : it->second.effective_audit_rate_bps();
    }

    std::vector<ElevationTarget> compute_bidirectional_elevation(
        std::string_view origin_id,
        int32_t initial_boost_bps
    ) const {
        std::string origin = detail::require_clean_id(origin_id, "originId");
        std::vector<ElevationTarget> targets;
        std::unordered_set<std::string> visited;
        visited.insert(origin);
        struct Hop {
            std::string id;
            int32_t depth;
        };
        std::deque<Hop> queue;
        queue.push_back(Hop{origin, 0});

        while (!queue.empty()) {
            Hop cur = std::move(queue.front());
            queue.pop_front();
            if (cur.depth >= max_flag_depth_) {
                continue;
            }
            int32_t next_depth = cur.depth + 1;
            int32_t boost_bps = compute_hop_boost_bps(initial_boost_bps, next_depth, max_flag_depth_);
            if (boost_bps <= 0) {
                continue;
            }

            if (auto pit = parents_.find(cur.id); pit != parents_.end()) {
                if (visited.insert(pit->second).second) {
                    targets.push_back(ElevationTarget{pit->second, next_depth, boost_bps});
                    queue.push_back(Hop{pit->second, next_depth});
                }
            }
            if (auto cit = children_.find(cur.id); cit != children_.end()) {
                for (const std::string &child : cit->second) {
                    if (visited.insert(child).second) {
                        targets.push_back(ElevationTarget{child, next_depth, boost_bps});
                        queue.push_back(Hop{child, next_depth});
                    }
                }
            }
            if (auto uit = undirected_.find(cur.id); uit != undirected_.end()) {
                for (const std::string &nb : uit->second) {
                    if (visited.insert(nb).second) {
                        targets.push_back(ElevationTarget{nb, next_depth, boost_bps});
                        queue.push_back(Hop{nb, next_depth});
                    }
                }
            }
        }
        return targets;
    }

    ElevationApplication apply_elevation(std::string_view origin_id, int32_t initial_boost_bps) {
        std::string origin = detail::require_clean_id(origin_id, "originId");
        if (initial_boost_bps < 0) {
            throw std::invalid_argument("kairos-collusion-elevation: initialBoostBps must be non-negative");
        }
        MutablePeer &origin_peer = ensure_peer(origin, std::nullopt);
        origin_peer.slash_count += 1;
        origin_peer.audit_boost_bps = detail::saturating_add_bps(origin_peer.audit_boost_bps, initial_boost_bps);

        std::vector<ElevationTarget> targets = compute_bidirectional_elevation(origin, initial_boost_bps);
        for (const ElevationTarget &t : targets) {
            MutablePeer &peer = ensure_peer(t.peer_id, std::nullopt);
            peer.audit_boost_bps = detail::saturating_add_bps(peer.audit_boost_bps, t.boost_bps);
        }

        const MutablePeer &updated_origin = peers_.at(origin);
        return ElevationApplication{
            origin,
            initial_boost_bps,
            updated_origin.audit_boost_bps,
            updated_origin.effective_audit_rate_bps(),
            targets.size(),
            std::move(targets),
        };
    }

    CleanDecayResult record_clean_audit(std::string_view peer_id, std::optional<int32_t> decay_opt = std::nullopt) {
        std::string id = detail::require_clean_id(peer_id, "peerId");
        int32_t decay = detail::require_bps(decay_opt.value_or(clean_decay_bps_), "decayBps", true);
        auto it = peers_.find(id);
        if (it == peers_.end()) {
            throw std::invalid_argument("kairos-collusion-elevation: unknown peer");
        }
        MutablePeer &peer = it->second;
        int32_t prev = peer.audit_boost_bps;
        int32_t next = std::max(0, prev - decay);
        peer.audit_boost_bps = next;
        peer.clean_audit_count += 1;
        return CleanDecayResult{id, prev, prev - next, next, peer.effective_audit_rate_bps()};
    }

private:
    struct MutablePeer {
        std::string peer_id;
        int32_t base_audit_rate_bps;
        int32_t audit_boost_bps = 0;
        uint64_t slash_count = 0;
        uint64_t clean_audit_count = 0;

        int32_t effective_audit_rate_bps() const noexcept {
            return std::min(BPS_DENOMINATOR, base_audit_rate_bps + audit_boost_bps);
        }

        PeerElevationState snapshot() const {
            return PeerElevationState{
                peer_id,
                base_audit_rate_bps,
                audit_boost_bps,
                effective_audit_rate_bps(),
                slash_count,
                clean_audit_count,
            };
        }
    };

    MutablePeer &ensure_peer(const std::string &clean_id, std::optional<int32_t> custom_base_rate) {
        auto it = peers_.find(clean_id);
        if (it == peers_.end()) {
            int32_t base = custom_base_rate.has_value()
                ? detail::require_bps(*custom_base_rate, "baseAuditRateBps", true)
                : base_audit_rate_bps_;
            peer_order_.push_back(clean_id);
            auto [inserted, _] = peers_.emplace(clean_id, MutablePeer{clean_id, base});
            return inserted->second;
        }
        if (custom_base_rate.has_value()) {
            it->second.base_audit_rate_bps = detail::require_bps(*custom_base_rate, "baseAuditRateBps", true);
        }
        return it->second;
    }

    void append_undirected(const std::string &from, const std::string &to) {
        auto &vec = undirected_[from];
        if (std::find(vec.begin(), vec.end(), to) == vec.end()) {
            vec.push_back(to);
        }
    }

    int32_t max_flag_depth_;
    int32_t default_initial_boost_bps_;
    int32_t clean_decay_bps_;
    int32_t base_audit_rate_bps_;
    std::vector<std::string> peer_order_;
    std::unordered_map<std::string, std::string> parents_;
    std::unordered_map<std::string, std::vector<std::string>> children_;
    std::unordered_map<std::string, std::vector<std::string>> undirected_;
    std::unordered_map<std::string, MutablePeer> peers_;
};

}  // namespace kairos::elevation

namespace {

void must(bool cond, const char *msg) {
    if (!cond) {
        throw std::runtime_error(std::string("CONFORMANCE ASSERTION FAILED: ") + msg);
    }
}

template <typename Fn>
void must_throw(Fn &&fn, const char *msg) {
    try {
        fn();
    } catch (const std::exception &) {
        return;
    }
    throw std::runtime_error(std::string("EXPECTED EXCEPTION NOT THROWN: ") + msg);
}

std::string format_targets(const std::vector<kairos::elevation::ElevationTarget> &targets) {
    std::ostringstream oss;
    for (std::size_t i = 0; i < targets.size(); ++i) {
        if (i > 0) {
            oss << ',';
        }
        oss << targets[i].peer_id << ':' << targets[i].depth << ':' << targets[i].boost_bps;
    }
    return oss.str();
}

}  // namespace

int main() {
    using namespace kairos::elevation;

    // 1. 8-node bidirectional invitation chain (n0..n7)
    CollusionAuditGraph chain(DEFAULT_MAX_FLAG_DEPTH);
    for (int i = 0; i < 7; ++i) {
        chain.add_invite("n" + std::to_string(i), "n" + std::to_string(i + 1));
    }
    ElevationApplication chain_res = chain.apply_elevation("n3", DEFAULT_INITIAL_BOOST_BPS);
    std::string chain_order = format_targets(chain_res.targets);
    must(chain_res.propagated_peers == 6, "chain_propagated == 6");
    must(chain_order == "n2:1:1250,n4:1:1250,n1:2:625,n5:2:625,n0:3:312,n6:3:312", "chain_order");
    must(chain.get_boost_bps("n7") == 0, "hop-4 containment");

    // 2. Cartel subtree
    CollusionAuditGraph cartel(DEFAULT_MAX_FLAG_DEPTH);
    cartel.add_invite("root", "lt-a");
    cartel.add_invite("root", "lt-b");
    cartel.add_invite("lt-a", "leaf-a1");
    cartel.add_invite("lt-a", "leaf-a2");
    cartel.add_invite("lt-b", "leaf-b1");
    cartel.add_invite("leaf-a1", "sub-a1");
    cartel.add_invite("sub-a1", "deep-a1");
    cartel.add_invite("leaf-b1", "far-b1");
    ElevationApplication cartel_res = cartel.apply_elevation("leaf-a1", DEFAULT_INITIAL_BOOST_BPS);
    std::string cartel_order = format_targets(cartel_res.targets);
    must(cartel_res.propagated_peers == 6, "cartel_propagated == 6");
    must(cartel.get_boost_bps("leaf-b1") == 0, "cousin hop-4 containment");

    // 3. Shift-wrap immunity on 37-node deep chain (d0..d36, maxFlagDepth=40, initialBoost=0x40000000)
    CollusionAuditGraph deep(40);
    for (int i = 0; i < 36; ++i) {
        deep.add_invite("d" + std::to_string(i), "d" + std::to_string(i + 1));
    }
    std::vector<ElevationTarget> deep_targets = deep.compute_bidirectional_elevation("d0", 0x40000000);
    must(deep_targets.size() == 30, "deep chain stops cleanly at depth 30");
    must(deep_targets[29].depth == 30 && deep_targets[29].boost_bps == 1, "depth 30 boost == 1");

    // 4. Cycle-safe general undirected graph
    CollusionAuditGraph cycle(DEFAULT_MAX_FLAG_DEPTH);
    cycle.add_edge("c0", "c1");
    cycle.add_edge("c1", "c2");
    cycle.add_edge("c2", "c0");
    cycle.add_edge("c1", "c3");
    cycle.add_edge("c2", "c3");
    cycle.add_edge("c3", "c4");
    cycle.add_edge("c4", "c5");
    cycle.add_edge("c4", "c1");
    cycle.add_edge("c5", "c6");
    cycle.add_edge("c0", "c1");
    ElevationApplication cycle_res = cycle.apply_elevation("c0", DEFAULT_INITIAL_BOOST_BPS);
    std::string cycle_order = format_targets(cycle_res.targets);
    must(cycle_res.propagated_peers == 5, "cycle_propagated == 5");
    must(cycle.get_boost_bps("c6") == 0, "cycle hop-4 containment");

    // 5. Saturation at 10,000 bps and clean audit decay (-250 bps) with 0 floor
    CollusionAuditGraph sat(DEFAULT_MAX_FLAG_DEPTH, DEFAULT_INITIAL_BOOST_BPS, DEFAULT_CLEAN_DECAY_BPS, 800);
    sat.add_invite("sat-origin", "sat-hop1");
    sat.add_invite("sat-hop1", "sat-hop2");
    for (int i = 0; i < 5; ++i) {
        (void)sat.apply_elevation("sat-origin", DEFAULT_INITIAL_BOOST_BPS);
    }
    int32_t sat_origin_boost_5 = sat.get_boost_bps("sat-origin");
    int32_t sat_origin_rate_5 = sat.get_audit_rate_bps("sat-origin");
    int32_t sat_hop1_boost_5 = sat.get_boost_bps("sat-hop1");
    int32_t sat_hop1_rate_5 = sat.get_audit_rate_bps("sat-hop1");
    int32_t sat_hop2_boost_5 = sat.get_boost_bps("sat-hop2");
    must(sat_origin_boost_5 == BPS_DENOMINATOR, "origin saturates at 10,000 bps");

    CleanDecayResult d1 = sat.record_clean_audit("sat-origin");
    for (int i = 0; i < 3; ++i) {
        (void)sat.record_clean_audit("sat-origin");
    }
    int32_t sat_origin_boost_d4 = sat.get_boost_bps("sat-origin");
    int32_t sat_origin_rate_d4 = sat.get_audit_rate_bps("sat-origin");

    for (int i = 0; i < 12; ++i) {
        (void)sat.record_clean_audit("sat-hop2");
    }
    int32_t sat_hop2_boost_12 = sat.get_boost_bps("sat-hop2");
    CleanDecayResult d13 = sat.record_clean_audit("sat-hop2");
    must(d13.audit_boost_bps_after == 0 && d13.effective_audit_rate_bps_after == 800, "decay floor 0");

    // 6. Edge-case & guard checks
    must(compute_hop_boost_bps(2500, 0, 3) == 0, "depth 0 -> 0");
    must(compute_hop_boost_bps(2500, 4, 3) == 0, "depth 4 -> 0");
    must(compute_hop_boost_bps(0, 1, 3) == 0, "zero boost -> 0");
    must(compute_hop_boost_bps(-2500, 1, 3) == 0, "negative boost -> 0");
    must(compute_hop_boost_bps(1, 1, 3) == 0, "boost 1 hop 1 -> 0");
    must(compute_hop_boost_bps(3, 1, 3) == 1 && compute_hop_boost_bps(3, 2, 3) == 0, "boost 3");
    CollusionAuditGraph guards;
    must_throw([&] { guards.add_invite("self", "self"); }, "self-invite rejected");
    must_throw([&] { guards.add_edge("self", "self"); }, "self-edge rejected");
    guards.add_invite("p1", "c1");
    must_throw([&] { guards.add_invite("p2", "c1"); }, "duplicate parent rejected");
    must_throw([&] { (void)guards.add_peer("bad|id"); }, "pipe rejected");
    must_throw([&] { (void)guards.add_peer(std::string_view("bad\0id", 6)); }, "NUL rejected");
    must_throw([&] { (void)guards.add_peer("   "); }, "blank rejected");
    must_throw([&] { (void)guards.add_peer(std::string(MAX_PEER_ID_LEN + 1, 'x')); }, "overlong rejected");
    std::string emoji32;
    std::string emoji33;
    for (int i = 0; i < 32; ++i) emoji32 += "\xF0\x9F\x98\x80";
    for (int i = 0; i < 33; ++i) emoji33 += "\xF0\x9F\x98\x80";
    (void)guards.add_peer(emoji32);
    must_throw([&] { (void)guards.add_peer(emoji33); }, "132 UTF-8 bytes rejected");
    must_throw([&] { (void)guards.record_clean_audit("unknown-peer"); }, "unknown peer decay rejected");
    must(guards.compute_bidirectional_elevation("isolated-peer", 2500).empty(), "isolated peer -> []");

    std::cout
        << "{"
        << "\"chain_propagated\":" << chain_res.propagated_peers
        << ",\"chain_order\":\"" << chain_order << "\""
        << ",\"chain_origin_boost\":" << chain_res.origin_boost_bps_after
        << ",\"chain_origin_rate\":" << chain_res.origin_audit_rate_bps_after
        << ",\"chain_hop1_anc_boost\":" << chain.get_boost_bps("n2")
        << ",\"chain_hop1_desc_boost\":" << chain.get_boost_bps("n4")
        << ",\"chain_hop2_anc_boost\":" << chain.get_boost_bps("n1")
        << ",\"chain_hop2_desc_boost\":" << chain.get_boost_bps("n5")
        << ",\"chain_hop3_anc_boost\":" << chain.get_boost_bps("n0")
        << ",\"chain_hop3_desc_boost\":" << chain.get_boost_bps("n6")
        << ",\"chain_hop4_boost\":" << chain.get_boost_bps("n7")
        << ",\"chain_hop4_rate\":" << chain.get_audit_rate_bps("n7")
        << ",\"cartel_propagated\":" << cartel_res.propagated_peers
        << ",\"cartel_order\":\"" << cartel_order << "\""
        << ",\"cartel_sibling_boost\":" << cartel.get_boost_bps("leaf-a2")
        << ",\"cartel_uncle_boost\":" << cartel.get_boost_bps("lt-b")
        << ",\"cartel_cousin_hop4_boost\":" << cartel.get_boost_bps("leaf-b1")
        << ",\"deep_targets_count\":" << deep_targets.size()
        << ",\"deep_first_boost\":" << deep_targets.front().boost_bps
        << ",\"deep_last_depth\":" << deep_targets.back().depth
        << ",\"deep_last_boost\":" << deep_targets.back().boost_bps
        << ",\"deep_hop31_direct\":" << compute_hop_boost_bps(0x40000000, 31, 40)
        << ",\"deep_hop32_direct\":" << compute_hop_boost_bps(0x40000000, 32, 40)
        << ",\"deep_hop33_direct\":" << compute_hop_boost_bps(0x40000000, 33, 40)
        << ",\"deep_hop40_direct\":" << compute_hop_boost_bps(0x40000000, 40, 40)
        << ",\"cycle_propagated\":" << cycle_res.propagated_peers
        << ",\"cycle_order\":\"" << cycle_order << "\""
        << ",\"cycle_c4_boost\":" << cycle.get_boost_bps("c4")
        << ",\"cycle_c6_hop4_boost\":" << cycle.get_boost_bps("c6")
        << ",\"sat_origin_boost_after_5\":" << sat_origin_boost_5
        << ",\"sat_origin_rate_after_5\":" << sat_origin_rate_5
        << ",\"sat_hop1_boost_after_5\":" << sat_hop1_boost_5
        << ",\"sat_hop1_rate_after_5\":" << sat_hop1_rate_5
        << ",\"sat_hop2_boost_after_5\":" << sat_hop2_boost_5
        << ",\"sat_origin_boost_decay1\":" << d1.audit_boost_bps_after
        << ",\"sat_origin_rate_decay1\":" << d1.effective_audit_rate_bps_after
        << ",\"sat_origin_boost_decay4\":" << sat_origin_boost_d4
        << ",\"sat_origin_rate_decay4\":" << sat_origin_rate_d4
        << ",\"sat_hop2_boost_after_12\":" << sat_hop2_boost_12
        << ",\"sat_hop2_boost_after_13\":" << d13.audit_boost_bps_after
        << ",\"sat_hop2_rate_after_13\":" << d13.effective_audit_rate_bps_after
        << ",\"guard_checks_ok\":true"
        << "}\n";
    return 0;
}
