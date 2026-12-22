/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 Kairos Collusion Elevation Contributors
 *
 * Kairos Collusion Elevation v1.0.0 — Zero-Dependency ISO C11 Reference Implementation.
 * Builds cleanly with:
 *   cc -std=c11 -O2 -Wall -Wextra -Werror -fsanitize=address,undefined
 * All heap allocations are explicitly released before exit for Linux LSan cleanliness.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define KCE_BPS_DENOMINATOR 10000
#define KCE_DEFAULT_MAX_FLAG_DEPTH 3
#define KCE_DEFAULT_INITIAL_BOOST_BPS 2500
#define KCE_DEFAULT_CLEAN_DECAY_BPS 250
#define KCE_DEFAULT_BASE_AUDIT_RATE_BPS 800
#define KCE_MAX_PEER_ID_LEN 128

typedef struct {
    size_t *items;
    size_t len;
    size_t cap;
} kce_idx_vec_t;

typedef struct {
    char *peer_id;
    int32_t base_audit_rate_bps;
    int32_t audit_boost_bps;
    uint64_t slash_count;
    uint64_t clean_audit_count;
    int64_t parent_idx; /* -1 if no invite parent */
    kce_idx_vec_t children;
    kce_idx_vec_t undirected;
} kce_peer_t;

typedef struct {
    int32_t max_flag_depth;
    int32_t default_initial_boost_bps;
    int32_t clean_decay_bps;
    int32_t base_audit_rate_bps;
    kce_peer_t *peers;
    size_t peer_count;
    size_t peer_cap;
} kce_graph_t;

typedef struct {
    size_t peer_idx;
    int32_t depth;
    int32_t boost_bps;
} kce_target_t;

typedef struct {
    kce_target_t *items;
    size_t len;
    size_t cap;
} kce_target_vec_t;

typedef struct {
    int32_t origin_boost_after;
    int32_t origin_rate_after;
    kce_target_vec_t targets;
} kce_elevation_result_t;

typedef struct {
    int32_t previous_boost_bps;
    int32_t decay_applied_bps;
    int32_t audit_boost_after;
    int32_t effective_rate_after;
} kce_decay_result_t;

static void kce_die(const char *msg) {
    fprintf(stderr, "FATAL: %s\n", msg);
    exit(1);
}

static bool kce_is_ascii_ws(unsigned char c) {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v';
}

/*
 * Validates a peer identifier slice (supports embedded NUL detection via explicit length).
 * Writes trimmed NUL-terminated copy into out[KCE_MAX_PEER_ID_LEN + 1].
 */
static bool kce_clean_id_n(const char *raw, size_t raw_len, char out[KCE_MAX_PEER_ID_LEN + 1]) {
    if (raw == NULL) {
        return false;
    }
    for (size_t i = 0; i < raw_len; i++) {
        if (raw[i] == '|' || raw[i] == '\0') {
            return false;
        }
    }
    size_t start = 0;
    size_t end = raw_len;
    while (start < end && kce_is_ascii_ws((unsigned char)raw[start])) {
        start++;
    }
    while (end > start && kce_is_ascii_ws((unsigned char)raw[end - 1])) {
        end--;
    }
    size_t trimmed_len = end - start;
    if (trimmed_len == 0 || trimmed_len > KCE_MAX_PEER_ID_LEN) {
        return false;
    }
    memcpy(out, raw + start, trimmed_len);
    out[trimmed_len] = '\0';
    return true;
}

static bool kce_clean_id(const char *raw, char out[KCE_MAX_PEER_ID_LEN + 1]) {
    if (raw == NULL) {
        return false;
    }
    return kce_clean_id_n(raw, strlen(raw), out);
}

static char *kce_dup_str(const char *s) {
    size_t n = strlen(s) + 1;
    char *copy = (char *)malloc(n);
    if (copy == NULL) {
        kce_die("out of memory duplicating string");
    }
    memcpy(copy, s, n);
    return copy;
}

static void kce_idx_vec_push_unique(kce_idx_vec_t *v, size_t idx) {
    for (size_t i = 0; i < v->len; i++) {
        if (v->items[i] == idx) {
            return;
        }
    }
    if (v->len == v->cap) {
        size_t new_cap = (v->cap == 0) ? 4 : v->cap * 2;
        size_t *next = (size_t *)realloc(v->items, new_cap * sizeof(size_t));
        if (next == NULL) {
            kce_die("out of memory growing index vector");
        }
        v->items = next;
        v->cap = new_cap;
    }
    v->items[v->len++] = idx;
}

static void kce_target_vec_push(kce_target_vec_t *v, kce_target_t t) {
    if (v->len == v->cap) {
        size_t new_cap = (v->cap == 0) ? 8 : v->cap * 2;
        kce_target_t *next = (kce_target_t *)realloc(v->items, new_cap * sizeof(kce_target_t));
        if (next == NULL) {
            kce_die("out of memory growing target vector");
        }
        v->items = next;
        v->cap = new_cap;
    }
    v->items[v->len++] = t;
}

static void kce_target_vec_free(kce_target_vec_t *v) {
    free(v->items);
    v->items = NULL;
    v->len = 0;
    v->cap = 0;
}

/*
 * Exact depth-decayed boost with unconditional shift-wrap and UB immunity:
 *   boost(h) = floor(initial_boost_bps / 2^h) for 1 <= h <= min(max_flag_depth, 30)
 *            = 0                              otherwise
 */
static int32_t kce_compute_hop_boost_bps(
    int32_t initial_boost_bps,
    int32_t depth,
    int32_t max_flag_depth
) {
    if (initial_boost_bps <= 0 || max_flag_depth <= 0 || depth < 1 || depth > max_flag_depth || depth >= 31) {
        return 0;
    }
    return (int32_t)((uint32_t)initial_boost_bps >> (uint32_t)depth);
}

static int32_t kce_saturating_add_bps(int32_t current_bps, int32_t delta_bps) {
    if (delta_bps <= 0) {
        return current_bps;
    }
    int32_t headroom = KCE_BPS_DENOMINATOR - current_bps;
    if (delta_bps >= headroom) {
        return KCE_BPS_DENOMINATOR;
    }
    return current_bps + delta_bps;
}

static bool kce_graph_init(
    kce_graph_t *g,
    int32_t max_flag_depth,
    int32_t default_initial_boost_bps,
    int32_t clean_decay_bps,
    int32_t base_audit_rate_bps
) {
    memset(g, 0, sizeof(*g));
    if (max_flag_depth <= 0) {
        return false;
    }
    if (default_initial_boost_bps < 1 || default_initial_boost_bps > KCE_BPS_DENOMINATOR) {
        return false;
    }
    if (clean_decay_bps < 1 || clean_decay_bps > KCE_BPS_DENOMINATOR) {
        return false;
    }
    if (base_audit_rate_bps < 0 || base_audit_rate_bps > KCE_BPS_DENOMINATOR) {
        return false;
    }
    g->max_flag_depth = max_flag_depth;
    g->default_initial_boost_bps = default_initial_boost_bps;
    g->clean_decay_bps = clean_decay_bps;
    g->base_audit_rate_bps = base_audit_rate_bps;
    return true;
}

static void kce_graph_free(kce_graph_t *g) {
    for (size_t i = 0; i < g->peer_count; i++) {
        free(g->peers[i].peer_id);
        free(g->peers[i].children.items);
        free(g->peers[i].undirected.items);
    }
    free(g->peers);
    memset(g, 0, sizeof(*g));
}

static int64_t kce_find_peer_clean(const kce_graph_t *g, const char *clean_id) {
    for (size_t i = 0; i < g->peer_count; i++) {
        if (strcmp(g->peers[i].peer_id, clean_id) == 0) {
            return (int64_t)i;
        }
    }
    return -1;
}

static size_t kce_ensure_peer_clean(kce_graph_t *g, const char *clean_id, int32_t base_rate_bps) {
    int64_t existing = kce_find_peer_clean(g, clean_id);
    if (existing >= 0) {
        return (size_t)existing;
    }
    if (g->peer_count == g->peer_cap) {
        size_t new_cap = (g->peer_cap == 0) ? 16 : g->peer_cap * 2;
        kce_peer_t *next = (kce_peer_t *)realloc(g->peers, new_cap * sizeof(kce_peer_t));
        if (next == NULL) {
            kce_die("out of memory growing peer table");
        }
        g->peers = next;
        g->peer_cap = new_cap;
    }
    size_t idx = g->peer_count++;
    memset(&g->peers[idx], 0, sizeof(kce_peer_t));
    g->peers[idx].peer_id = kce_dup_str(clean_id);
    g->peers[idx].base_audit_rate_bps = base_rate_bps;
    g->peers[idx].parent_idx = -1;
    return idx;
}

static bool kce_add_peer_n(kce_graph_t *g, const char *raw_id, size_t raw_len) {
    char clean[KCE_MAX_PEER_ID_LEN + 1];
    if (!kce_clean_id_n(raw_id, raw_len, clean)) {
        return false;
    }
    (void)kce_ensure_peer_clean(g, clean, g->base_audit_rate_bps);
    return true;
}

static bool kce_add_invite(kce_graph_t *g, const char *inviter_raw, const char *invitee_raw) {
    char inviter[KCE_MAX_PEER_ID_LEN + 1];
    char invitee[KCE_MAX_PEER_ID_LEN + 1];
    if (!kce_clean_id(inviter_raw, inviter) || !kce_clean_id(invitee_raw, invitee)) {
        return false;
    }
    if (strcmp(inviter, invitee) == 0) {
        return false;
    }
    int64_t existing_invitee = kce_find_peer_clean(g, invitee);
    if (existing_invitee >= 0 && g->peers[existing_invitee].parent_idx >= 0) {
        return false;
    }
    size_t inviter_idx = kce_ensure_peer_clean(g, inviter, g->base_audit_rate_bps);
    size_t invitee_idx = kce_ensure_peer_clean(g, invitee, g->base_audit_rate_bps);
    g->peers[invitee_idx].parent_idx = (int64_t)inviter_idx;
    kce_idx_vec_push_unique(&g->peers[inviter_idx].children, invitee_idx);
    return true;
}

static bool kce_add_edge(kce_graph_t *g, const char *a_raw, const char *b_raw) {
    char a[KCE_MAX_PEER_ID_LEN + 1];
    char b[KCE_MAX_PEER_ID_LEN + 1];
    if (!kce_clean_id(a_raw, a) || !kce_clean_id(b_raw, b)) {
        return false;
    }
    if (strcmp(a, b) == 0) {
        return false;
    }
    size_t a_idx = kce_ensure_peer_clean(g, a, g->base_audit_rate_bps);
    size_t b_idx = kce_ensure_peer_clean(g, b, g->base_audit_rate_bps);
    kce_idx_vec_push_unique(&g->peers[a_idx].undirected, b_idx);
    kce_idx_vec_push_unique(&g->peers[b_idx].undirected, a_idx);
    return true;
}

static int32_t kce_get_boost_bps(const kce_graph_t *g, const char *peer_raw) {
    char clean[KCE_MAX_PEER_ID_LEN + 1];
    if (!kce_clean_id(peer_raw, clean)) {
        return 0;
    }
    int64_t idx = kce_find_peer_clean(g, clean);
    return (idx < 0) ? 0 : g->peers[idx].audit_boost_bps;
}

static int32_t kce_get_audit_rate_bps(const kce_graph_t *g, const char *peer_raw) {
    char clean[KCE_MAX_PEER_ID_LEN + 1];
    if (!kce_clean_id(peer_raw, clean)) {
        return g->base_audit_rate_bps;
    }
    int64_t idx = kce_find_peer_clean(g, clean);
    if (idx < 0) {
        return g->base_audit_rate_bps;
    }
    int32_t sum = g->peers[idx].base_audit_rate_bps + g->peers[idx].audit_boost_bps;
    return (sum > KCE_BPS_DENOMINATOR) ? KCE_BPS_DENOMINATOR : sum;
}

typedef struct {
    size_t peer_idx;
    int32_t depth;
} kce_hop_t;

static bool kce_compute_bidirectional_elevation(
    const kce_graph_t *g,
    const char *origin_raw,
    int32_t initial_boost_bps,
    kce_target_vec_t *out_targets
) {
    memset(out_targets, 0, sizeof(*out_targets));
    char origin[KCE_MAX_PEER_ID_LEN + 1];
    if (!kce_clean_id(origin_raw, origin)) {
        return false;
    }
    int64_t origin_idx = kce_find_peer_clean(g, origin);
    if (origin_idx < 0) {
        return true; /* valid isolated peer -> empty targets */
    }
    size_t n = g->peer_count;
    bool *visited = (bool *)calloc(n, sizeof(bool));
    kce_hop_t *queue = (kce_hop_t *)malloc(n * sizeof(kce_hop_t));
    if (visited == NULL || queue == NULL) {
        free(visited);
        free(queue);
        kce_die("out of memory in BFS");
    }

    size_t head = 0;
    size_t tail = 0;
    visited[origin_idx] = true;
    queue[tail++] = (kce_hop_t){ .peer_idx = (size_t)origin_idx, .depth = 0 };

    while (head < tail) {
        kce_hop_t cur = queue[head++];
        if (cur.depth >= g->max_flag_depth) {
            continue;
        }
        int32_t next_depth = cur.depth + 1;
        int32_t boost_bps = kce_compute_hop_boost_bps(initial_boost_bps, next_depth, g->max_flag_depth);
        if (boost_bps <= 0) {
            continue;
        }

        const kce_peer_t *p = &g->peers[cur.peer_idx];
        if (p->parent_idx >= 0) {
            size_t nb = (size_t)p->parent_idx;
            if (!visited[nb]) {
                visited[nb] = true;
                kce_target_vec_push(out_targets, (kce_target_t){ .peer_idx = nb, .depth = next_depth, .boost_bps = boost_bps });
                queue[tail++] = (kce_hop_t){ .peer_idx = nb, .depth = next_depth };
            }
        }
        for (size_t i = 0; i < p->children.len; i++) {
            size_t nb = p->children.items[i];
            if (!visited[nb]) {
                visited[nb] = true;
                kce_target_vec_push(out_targets, (kce_target_t){ .peer_idx = nb, .depth = next_depth, .boost_bps = boost_bps });
                queue[tail++] = (kce_hop_t){ .peer_idx = nb, .depth = next_depth };
            }
        }
        for (size_t i = 0; i < p->undirected.len; i++) {
            size_t nb = p->undirected.items[i];
            if (!visited[nb]) {
                visited[nb] = true;
                kce_target_vec_push(out_targets, (kce_target_t){ .peer_idx = nb, .depth = next_depth, .boost_bps = boost_bps });
                queue[tail++] = (kce_hop_t){ .peer_idx = nb, .depth = next_depth };
            }
        }
    }

    free(visited);
    free(queue);
    return true;
}

static bool kce_apply_elevation(
    kce_graph_t *g,
    const char *origin_raw,
    int32_t initial_boost_bps,
    kce_elevation_result_t *out_res
) {
    memset(out_res, 0, sizeof(*out_res));
    char origin[KCE_MAX_PEER_ID_LEN + 1];
    if (!kce_clean_id(origin_raw, origin) || initial_boost_bps < 0) {
        return false;
    }
    size_t origin_idx = kce_ensure_peer_clean(g, origin, g->base_audit_rate_bps);
    g->peers[origin_idx].slash_count += 1;
    g->peers[origin_idx].audit_boost_bps =
        kce_saturating_add_bps(g->peers[origin_idx].audit_boost_bps, initial_boost_bps);

    if (!kce_compute_bidirectional_elevation(g, origin, initial_boost_bps, &out_res->targets)) {
        return false;
    }
    for (size_t i = 0; i < out_res->targets.len; i++) {
        size_t idx = out_res->targets.items[i].peer_idx;
        g->peers[idx].audit_boost_bps =
            kce_saturating_add_bps(g->peers[idx].audit_boost_bps, out_res->targets.items[i].boost_bps);
    }

    out_res->origin_boost_after = g->peers[origin_idx].audit_boost_bps;
    int32_t sum = g->peers[origin_idx].base_audit_rate_bps + g->peers[origin_idx].audit_boost_bps;
    out_res->origin_rate_after = (sum > KCE_BPS_DENOMINATOR) ? KCE_BPS_DENOMINATOR : sum;
    return true;
}

static bool kce_record_clean_audit(
    kce_graph_t *g,
    const char *peer_raw,
    int32_t decay_bps,
    kce_decay_result_t *out_res
) {
    memset(out_res, 0, sizeof(*out_res));
    char clean[KCE_MAX_PEER_ID_LEN + 1];
    if (!kce_clean_id(peer_raw, clean) || decay_bps < 0 || decay_bps > KCE_BPS_DENOMINATOR) {
        return false;
    }
    int64_t idx = kce_find_peer_clean(g, clean);
    if (idx < 0) {
        return false;
    }
    int32_t prev = g->peers[idx].audit_boost_bps;
    int32_t next = (prev > decay_bps) ? (prev - decay_bps) : 0;
    g->peers[idx].audit_boost_bps = next;
    g->peers[idx].clean_audit_count += 1;
    int32_t sum = g->peers[idx].base_audit_rate_bps + next;
    out_res->previous_boost_bps = prev;
    out_res->decay_applied_bps = prev - next;
    out_res->audit_boost_after = next;
    out_res->effective_rate_after = (sum > KCE_BPS_DENOMINATOR) ? KCE_BPS_DENOMINATOR : sum;
    return true;
}

static void kce_must(bool cond, const char *msg) {
    if (!cond) {
        fprintf(stderr, "CONFORMANCE ASSERTION FAILED: %s\n", msg);
        exit(1);
    }
}

static void kce_format_targets(
    const kce_graph_t *g,
    const kce_target_vec_t *targets,
    char *buf,
    size_t buf_size
) {
    size_t pos = 0;
    buf[0] = '\0';
    for (size_t i = 0; i < targets->len; i++) {
        const kce_target_t *t = &targets->items[i];
        int written = snprintf(
            buf + pos,
            buf_size - pos,
            "%s%s:%d:%d",
            (i > 0) ? "," : "",
            g->peers[t->peer_idx].peer_id,
            (int)t->depth,
            (int)t->boost_bps
        );
        kce_must(written > 0 && (size_t)written < buf_size - pos, "format_targets buffer overflow");
        pos += (size_t)written;
    }
}

int main(void) {
    /* 1. 8-node bidirectional invitation chain (n0..n7) */
    kce_graph_t chain;
    kce_must(kce_graph_init(&chain, KCE_DEFAULT_MAX_FLAG_DEPTH, KCE_DEFAULT_INITIAL_BOOST_BPS,
        KCE_DEFAULT_CLEAN_DECAY_BPS, KCE_DEFAULT_BASE_AUDIT_RATE_BPS), "init chain");
    for (int i = 0; i < 7; i++) {
        char a[16];
        char b[16];
        snprintf(a, sizeof(a), "n%d", i);
        snprintf(b, sizeof(b), "n%d", i + 1);
        kce_must(kce_add_invite(&chain, a, b), "add chain invite");
    }
    kce_elevation_result_t chain_res;
    kce_must(kce_apply_elevation(&chain, "n3", KCE_DEFAULT_INITIAL_BOOST_BPS, &chain_res), "apply chain");
    char chain_order[512];
    kce_format_targets(&chain, &chain_res.targets, chain_order, sizeof(chain_order));
    kce_must(chain_res.targets.len == 6, "chain_propagated == 6");
    kce_must(strcmp(chain_order, "n2:1:1250,n4:1:1250,n1:2:625,n5:2:625,n0:3:312,n6:3:312") == 0, "chain_order");
    kce_must(kce_get_boost_bps(&chain, "n7") == 0, "hop-4 containment");

    /* 2. Cartel subtree */
    kce_graph_t cartel;
    kce_must(kce_graph_init(&cartel, KCE_DEFAULT_MAX_FLAG_DEPTH, KCE_DEFAULT_INITIAL_BOOST_BPS,
        KCE_DEFAULT_CLEAN_DECAY_BPS, KCE_DEFAULT_BASE_AUDIT_RATE_BPS), "init cartel");
    kce_must(kce_add_invite(&cartel, "root", "lt-a"), "cartel 1");
    kce_must(kce_add_invite(&cartel, "root", "lt-b"), "cartel 2");
    kce_must(kce_add_invite(&cartel, "lt-a", "leaf-a1"), "cartel 3");
    kce_must(kce_add_invite(&cartel, "lt-a", "leaf-a2"), "cartel 4");
    kce_must(kce_add_invite(&cartel, "lt-b", "leaf-b1"), "cartel 5");
    kce_must(kce_add_invite(&cartel, "leaf-a1", "sub-a1"), "cartel 6");
    kce_must(kce_add_invite(&cartel, "sub-a1", "deep-a1"), "cartel 7");
    kce_must(kce_add_invite(&cartel, "leaf-b1", "far-b1"), "cartel 8");
    kce_elevation_result_t cartel_res;
    kce_must(kce_apply_elevation(&cartel, "leaf-a1", KCE_DEFAULT_INITIAL_BOOST_BPS, &cartel_res), "apply cartel");
    char cartel_order[512];
    kce_format_targets(&cartel, &cartel_res.targets, cartel_order, sizeof(cartel_order));
    kce_must(cartel_res.targets.len == 6, "cartel_propagated == 6");
    kce_must(kce_get_boost_bps(&cartel, "leaf-b1") == 0, "cousin hop-4 containment");

    /* 3. Shift-wrap immunity on 37-node deep chain (d0..d36, maxFlagDepth=40, initialBoost=0x40000000) */
    kce_graph_t deep;
    kce_must(kce_graph_init(&deep, 40, KCE_DEFAULT_INITIAL_BOOST_BPS,
        KCE_DEFAULT_CLEAN_DECAY_BPS, KCE_DEFAULT_BASE_AUDIT_RATE_BPS), "init deep");
    for (int i = 0; i < 36; i++) {
        char a[16];
        char b[16];
        snprintf(a, sizeof(a), "d%d", i);
        snprintf(b, sizeof(b), "d%d", i + 1);
        kce_must(kce_add_invite(&deep, a, b), "add deep invite");
    }
    kce_target_vec_t deep_targets;
    kce_must(kce_compute_bidirectional_elevation(&deep, "d0", 0x40000000, &deep_targets), "deep bfs");
    kce_must(deep_targets.len == 30, "deep chain stops cleanly at depth 30");
    kce_must(deep_targets.items[29].depth == 30 && deep_targets.items[29].boost_bps == 1, "depth 30 boost == 1");

    /* 4. Cycle-safe general undirected graph */
    kce_graph_t cycle;
    kce_must(kce_graph_init(&cycle, KCE_DEFAULT_MAX_FLAG_DEPTH, KCE_DEFAULT_INITIAL_BOOST_BPS,
        KCE_DEFAULT_CLEAN_DECAY_BPS, KCE_DEFAULT_BASE_AUDIT_RATE_BPS), "init cycle");
    kce_must(kce_add_edge(&cycle, "c0", "c1"), "e1");
    kce_must(kce_add_edge(&cycle, "c1", "c2"), "e2");
    kce_must(kce_add_edge(&cycle, "c2", "c0"), "e3");
    kce_must(kce_add_edge(&cycle, "c1", "c3"), "e4");
    kce_must(kce_add_edge(&cycle, "c2", "c3"), "e5");
    kce_must(kce_add_edge(&cycle, "c3", "c4"), "e6");
    kce_must(kce_add_edge(&cycle, "c4", "c5"), "e7");
    kce_must(kce_add_edge(&cycle, "c4", "c1"), "e8");
    kce_must(kce_add_edge(&cycle, "c5", "c6"), "e9");
    kce_must(kce_add_edge(&cycle, "c0", "c1"), "e10 dup");
    kce_elevation_result_t cycle_res;
    kce_must(kce_apply_elevation(&cycle, "c0", KCE_DEFAULT_INITIAL_BOOST_BPS, &cycle_res), "apply cycle");
    char cycle_order[512];
    kce_format_targets(&cycle, &cycle_res.targets, cycle_order, sizeof(cycle_order));
    kce_must(cycle_res.targets.len == 5, "cycle_propagated == 5");
    kce_must(kce_get_boost_bps(&cycle, "c6") == 0, "cycle hop-4 containment");

    /* 5. Saturation at 10,000 bps and clean audit decay (-250 bps) with 0 floor */
    kce_graph_t sat;
    kce_must(kce_graph_init(&sat, KCE_DEFAULT_MAX_FLAG_DEPTH, KCE_DEFAULT_INITIAL_BOOST_BPS,
        KCE_DEFAULT_CLEAN_DECAY_BPS, 800), "init sat");
    kce_must(kce_add_invite(&sat, "sat-origin", "sat-hop1"), "sat 1");
    kce_must(kce_add_invite(&sat, "sat-hop1", "sat-hop2"), "sat 2");
    for (int i = 0; i < 5; i++) {
        kce_elevation_result_t tmp;
        kce_must(kce_apply_elevation(&sat, "sat-origin", KCE_DEFAULT_INITIAL_BOOST_BPS, &tmp), "sat slash");
        kce_target_vec_free(&tmp.targets);
    }
    int32_t sat_origin_boost_5 = kce_get_boost_bps(&sat, "sat-origin");
    int32_t sat_origin_rate_5 = kce_get_audit_rate_bps(&sat, "sat-origin");
    int32_t sat_hop1_boost_5 = kce_get_boost_bps(&sat, "sat-hop1");
    int32_t sat_hop1_rate_5 = kce_get_audit_rate_bps(&sat, "sat-hop1");
    int32_t sat_hop2_boost_5 = kce_get_boost_bps(&sat, "sat-hop2");
    kce_must(sat_origin_boost_5 == KCE_BPS_DENOMINATOR, "origin saturates at 10,000 bps");

    kce_decay_result_t d1;
    kce_must(kce_record_clean_audit(&sat, "sat-origin", sat.clean_decay_bps, &d1), "decay 1");
    for (int i = 0; i < 3; i++) {
        kce_decay_result_t tmp;
        kce_must(kce_record_clean_audit(&sat, "sat-origin", sat.clean_decay_bps, &tmp), "decay loop");
    }
    int32_t sat_origin_boost_d4 = kce_get_boost_bps(&sat, "sat-origin");
    int32_t sat_origin_rate_d4 = kce_get_audit_rate_bps(&sat, "sat-origin");

    for (int i = 0; i < 12; i++) {
        kce_decay_result_t tmp;
        kce_must(kce_record_clean_audit(&sat, "sat-hop2", sat.clean_decay_bps, &tmp), "hop2 decay");
    }
    int32_t sat_hop2_boost_12 = kce_get_boost_bps(&sat, "sat-hop2");
    kce_decay_result_t d13;
    kce_must(kce_record_clean_audit(&sat, "sat-hop2", sat.clean_decay_bps, &d13), "hop2 decay 13");
    kce_must(d13.audit_boost_after == 0 && d13.effective_rate_after == 800, "decay floor 0");

    /* 6. Edge-case & guard checks */
    kce_must(kce_compute_hop_boost_bps(2500, 0, 3) == 0, "depth 0 -> 0");
    kce_must(kce_compute_hop_boost_bps(2500, 4, 3) == 0, "depth 4 -> 0");
    kce_must(kce_compute_hop_boost_bps(0, 1, 3) == 0, "zero boost -> 0");
    kce_must(kce_compute_hop_boost_bps(-2500, 1, 3) == 0, "negative boost -> 0");
    kce_must(kce_compute_hop_boost_bps(1, 1, 3) == 0, "boost 1 hop 1 -> 0");
    kce_must(kce_compute_hop_boost_bps(3, 1, 3) == 1 && kce_compute_hop_boost_bps(3, 2, 3) == 0, "boost 3");

    kce_graph_t guards;
    kce_must(kce_graph_init(&guards, KCE_DEFAULT_MAX_FLAG_DEPTH, KCE_DEFAULT_INITIAL_BOOST_BPS,
        KCE_DEFAULT_CLEAN_DECAY_BPS, KCE_DEFAULT_BASE_AUDIT_RATE_BPS), "init guards");
    kce_must(!kce_add_invite(&guards, "self", "self"), "self-invite rejected");
    kce_must(!kce_add_edge(&guards, "self", "self"), "self-edge rejected");
    kce_must(kce_add_invite(&guards, "p1", "c1"), "valid invite");
    kce_must(!kce_add_invite(&guards, "p2", "c1"), "duplicate parent rejected");
    kce_must(!kce_add_peer_n(&guards, "bad|id", 6), "pipe rejected");
    kce_must(!kce_add_peer_n(&guards, "bad\0id", 6), "NUL rejected");
    kce_must(!kce_add_peer_n(&guards, "   ", 3), "blank rejected");
    char overlong[KCE_MAX_PEER_ID_LEN + 2];
    memset(overlong, 'x', KCE_MAX_PEER_ID_LEN + 1);
    overlong[KCE_MAX_PEER_ID_LEN + 1] = '\0';
    kce_must(!kce_add_peer_n(&guards, overlong, KCE_MAX_PEER_ID_LEN + 1), "overlong rejected");
    char emoji32[129];
    char emoji33[133];
    for (int i = 0; i < 32; i++) {
        memcpy(emoji32 + i * 4, "\xF0\x9F\x98\x80", 4);
    }
    emoji32[128] = '\0';
    for (int i = 0; i < 33; i++) {
        memcpy(emoji33 + i * 4, "\xF0\x9F\x98\x80", 4);
    }
    emoji33[132] = '\0';
    kce_must(kce_add_peer_n(&guards, emoji32, 128), "128 UTF-8 bytes accepted");
    kce_must(!kce_add_peer_n(&guards, emoji33, 132), "132 UTF-8 bytes rejected");
    kce_decay_result_t missing_decay;
    kce_must(!kce_record_clean_audit(&guards, "unknown-peer", guards.clean_decay_bps, &missing_decay), "unknown peer");
    kce_target_vec_t isolated;
    kce_must(kce_compute_bidirectional_elevation(&guards, "isolated-peer", 2500, &isolated), "isolated ok");
    kce_must(isolated.len == 0, "isolated peer -> []");
    kce_target_vec_free(&isolated);

    printf(
        "{\"chain_propagated\":%zu,\"chain_order\":\"%s\",\"chain_origin_boost\":%d,\"chain_origin_rate\":%d,"
        "\"chain_hop1_anc_boost\":%d,\"chain_hop1_desc_boost\":%d,\"chain_hop2_anc_boost\":%d,"
        "\"chain_hop2_desc_boost\":%d,\"chain_hop3_anc_boost\":%d,\"chain_hop3_desc_boost\":%d,"
        "\"chain_hop4_boost\":%d,\"chain_hop4_rate\":%d,\"cartel_propagated\":%zu,"
        "\"cartel_order\":\"%s\",\"cartel_sibling_boost\":%d,\"cartel_uncle_boost\":%d,"
        "\"cartel_cousin_hop4_boost\":%d,\"deep_targets_count\":%zu,\"deep_first_boost\":%d,"
        "\"deep_last_depth\":%d,\"deep_last_boost\":%d,\"deep_hop31_direct\":%d,"
        "\"deep_hop32_direct\":%d,\"deep_hop33_direct\":%d,\"deep_hop40_direct\":%d,"
        "\"cycle_propagated\":%zu,\"cycle_order\":\"%s\",\"cycle_c4_boost\":%d,"
        "\"cycle_c6_hop4_boost\":%d,\"sat_origin_boost_after_5\":%d,\"sat_origin_rate_after_5\":%d,"
        "\"sat_hop1_boost_after_5\":%d,\"sat_hop1_rate_after_5\":%d,\"sat_hop2_boost_after_5\":%d,"
        "\"sat_origin_boost_decay1\":%d,\"sat_origin_rate_decay1\":%d,\"sat_origin_boost_decay4\":%d,"
        "\"sat_origin_rate_decay4\":%d,\"sat_hop2_boost_after_12\":%d,\"sat_hop2_boost_after_13\":%d,"
        "\"sat_hop2_rate_after_13\":%d,\"guard_checks_ok\":true}\n",
        chain_res.targets.len,
        chain_order,
        (int)chain_res.origin_boost_after,
        (int)chain_res.origin_rate_after,
        (int)kce_get_boost_bps(&chain, "n2"),
        (int)kce_get_boost_bps(&chain, "n4"),
        (int)kce_get_boost_bps(&chain, "n1"),
        (int)kce_get_boost_bps(&chain, "n5"),
        (int)kce_get_boost_bps(&chain, "n0"),
        (int)kce_get_boost_bps(&chain, "n6"),
        (int)kce_get_boost_bps(&chain, "n7"),
        (int)kce_get_audit_rate_bps(&chain, "n7"),
        cartel_res.targets.len,
        cartel_order,
        (int)kce_get_boost_bps(&cartel, "leaf-a2"),
        (int)kce_get_boost_bps(&cartel, "lt-b"),
        (int)kce_get_boost_bps(&cartel, "leaf-b1"),
        deep_targets.len,
        (int)deep_targets.items[0].boost_bps,
        (int)deep_targets.items[deep_targets.len - 1].depth,
        (int)deep_targets.items[deep_targets.len - 1].boost_bps,
        (int)kce_compute_hop_boost_bps(0x40000000, 31, 40),
        (int)kce_compute_hop_boost_bps(0x40000000, 32, 40),
        (int)kce_compute_hop_boost_bps(0x40000000, 33, 40),
        (int)kce_compute_hop_boost_bps(0x40000000, 40, 40),
        cycle_res.targets.len,
        cycle_order,
        (int)kce_get_boost_bps(&cycle, "c4"),
        (int)kce_get_boost_bps(&cycle, "c6"),
        (int)sat_origin_boost_5,
        (int)sat_origin_rate_5,
        (int)sat_hop1_boost_5,
        (int)sat_hop1_rate_5,
        (int)sat_hop2_boost_5,
        (int)d1.audit_boost_after,
        (int)d1.effective_rate_after,
        (int)sat_origin_boost_d4,
        (int)sat_origin_rate_d4,
        (int)sat_hop2_boost_12,
        (int)d13.audit_boost_after,
        (int)d13.effective_rate_after
    );

    /* Release every allocation cleanly (zero leaks under Linux LSan). */
    kce_target_vec_free(&chain_res.targets);
    kce_target_vec_free(&cartel_res.targets);
    kce_target_vec_free(&deep_targets);
    kce_target_vec_free(&cycle_res.targets);
    kce_graph_free(&chain);
    kce_graph_free(&cartel);
    kce_graph_free(&deep);
    kce_graph_free(&cycle);
    kce_graph_free(&sat);
    kce_graph_free(&guards);
    return 0;
}
