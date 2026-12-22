/**
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 Kairos Collusion Elevation Contributors
 *
 * Kairos Collusion Elevation v1.0.0 — Zero-Dependency ESM JavaScript Reference Implementation.
 * 3-Hop Bidirectional Depth-Decaying Graph Collusion Audit Elevation (50% / 25% / 12.5%)
 * with hop-4 containment, nextDepth >= 31 shift-wrap immunity, cycle-safe BFS,
 * deterministic peer ordering, 10,000 bps saturation, and -250 bps clean decay.
 */

export const BPS_DENOMINATOR = 10_000;
export const DEFAULT_MAX_FLAG_DEPTH = 3;
export const DEFAULT_INITIAL_BOOST_BPS = 2_500;
export const DEFAULT_CLEAN_DECAY_BPS = 250;
export const DEFAULT_BASE_AUDIT_RATE_BPS = 800;
export const MAX_PEER_ID_LEN = 128;

const UTF8_ENCODER = new TextEncoder();

function isAsciiWhitespace(code) {
  return (
    code === 0x20 || // ' '
    code === 0x09 || // '\t'
    code === 0x0a || // '\n'
    code === 0x0d || // '\r'
    code === 0x0c || // '\f'
    code === 0x0b    // '\v'
  );
}

function trimAsciiWhitespace(value) {
  let start = 0;
  let end = value.length;
  while (start < end && isAsciiWhitespace(value.charCodeAt(start))) {
    start += 1;
  }
  while (end > start && isAsciiWhitespace(value.charCodeAt(end - 1))) {
    end -= 1;
  }
  return start === 0 && end === value.length ? value : value.slice(start, end);
}

function requireCleanId(value, label) {
  if (typeof value !== "string") {
    throw new TypeError(`kairos-collusion-elevation: ${label} must be a string`);
  }
  if (value.includes("|") || value.includes("\0")) {
    throw new Error(`kairos-collusion-elevation: ${label} must not contain '|' delimiter or NUL`);
  }
  const trimmed = trimAsciiWhitespace(value);
  if (trimmed.length === 0) {
    throw new Error(`kairos-collusion-elevation: empty ${label}`);
  }
  if (UTF8_ENCODER.encode(trimmed).byteLength > MAX_PEER_ID_LEN) {
    throw new RangeError(
      `kairos-collusion-elevation: ${label} exceeds ${MAX_PEER_ID_LEN} UTF-8 bytes`,
    );
  }
  return trimmed;
}

function requireSafeInt(value, label) {
  if (!Number.isSafeInteger(value)) {
    throw new RangeError(`kairos-collusion-elevation: ${label} must be a safe integer (got ${value})`);
  }
  return value;
}

function requirePositiveInt(value, label) {
  requireSafeInt(value, label);
  if (value <= 0) {
    throw new RangeError(`kairos-collusion-elevation: ${label} must be positive (got ${value})`);
  }
  return value;
}

function requireBps(value, label, allowZero = true) {
  requireSafeInt(value, label);
  const min = allowZero ? 0 : 1;
  if (value < min || value > BPS_DENOMINATOR) {
    throw new RangeError(
      `kairos-collusion-elevation: ${label} must be in [${min}, ${BPS_DENOMINATOR}] (got ${value})`,
    );
  }
  return value;
}

function saturatingAddBps(currentBps, deltaBps) {
  if (!Number.isFinite(deltaBps)) return currentBps;
  const delta = Math.trunc(deltaBps);
  if (delta <= 0) return currentBps;
  const headroom = BPS_DENOMINATOR - currentBps;
  if (delta >= headroom) return BPS_DENOMINATOR;
  return currentBps + delta;
}

/**
 * Computes the depth-decayed audit boost in basis points at hop `depth`:
 *
 *   boost(h) = floor(initialBoostBps / 2^h)  for 1 <= h <= min(maxFlagDepth, 30)
 *            = 0                              otherwise
 *
 * Strictly enforces `depth >= 31 -> 0` to eliminate 32-bit shift-count modulo wraparound
 * (`>> 32 == >> 0`) in JavaScript/Java and shift-width undefined behavior in C/C++.
 *
 * @param {number} initialBoostBps
 * @param {number} depth
 * @param {number} [maxFlagDepth=DEFAULT_MAX_FLAG_DEPTH]
 * @returns {number}
 */
export function computeHopBoostBps(
  initialBoostBps,
  depth,
  maxFlagDepth = DEFAULT_MAX_FLAG_DEPTH,
) {
  if (
    !Number.isFinite(initialBoostBps) ||
    !Number.isFinite(depth) ||
    !Number.isFinite(maxFlagDepth)
  ) {
    return 0;
  }
  const boost = Math.trunc(initialBoostBps);
  const hop = Math.trunc(depth);
  const limit = Math.trunc(maxFlagDepth);
  if (boost <= 0 || limit <= 0 || hop < 1 || hop > limit || hop >= 31) {
    return 0;
  }
  return Math.floor(boost / (2 ** hop));
}

/**
 * 3-Hop Bidirectional Depth-Decaying Collusion Audit Elevation Graph.
 *
 * Supports directed invitation trees (`addInvite`), general undirected graphs with
 * arbitrary cycles (`addEdge`), pure cycle-safe BFS elevation queries
 * (`computeBidirectionalElevation`), stateful saturating boost application
 * (`applyElevation`), and linear clean-audit decay (`recordCleanAudit`).
 */
export class CollusionAuditGraph {
  #parents = new Map();
  #children = new Map();
  #undirected = new Map();
  #peers = new Map();

  constructor(options = undefined) {
    const opts = options ?? {};
    this.maxFlagDepth = requirePositiveInt(
      opts.maxFlagDepth ?? DEFAULT_MAX_FLAG_DEPTH,
      "maxFlagDepth",
    );
    this.defaultInitialBoostBps = requireBps(
      opts.defaultInitialBoostBps ?? DEFAULT_INITIAL_BOOST_BPS,
      "defaultInitialBoostBps",
      false,
    );
    this.cleanDecayBps = requireBps(
      opts.cleanDecayBps ?? DEFAULT_CLEAN_DECAY_BPS,
      "cleanDecayBps",
      false,
    );
    this.baseAuditRateBps = requireBps(
      opts.baseAuditRateBps ?? DEFAULT_BASE_AUDIT_RATE_BPS,
      "baseAuditRateBps",
      true,
    );
  }

  #ensurePeer(cleanId, customBaseRateBps = undefined) {
    let st = this.#peers.get(cleanId);
    if (!st) {
      const baseRate =
        customBaseRateBps === undefined
          ? this.baseAuditRateBps
          : requireBps(customBaseRateBps, "baseAuditRateBps", true);
      st = {
        peerId: cleanId,
        baseAuditRateBps: baseRate,
        auditBoostBps: 0,
        slashCount: 0,
        cleanAuditCount: 0,
      };
      this.#peers.set(cleanId, st);
    } else if (customBaseRateBps !== undefined) {
      st.baseAuditRateBps = requireBps(customBaseRateBps, "baseAuditRateBps", true);
    }
    return st;
  }

  #snapshotPeer(st) {
    return {
      peerId: st.peerId,
      baseAuditRateBps: st.baseAuditRateBps,
      auditBoostBps: st.auditBoostBps,
      effectiveAuditRateBps: Math.min(BPS_DENOMINATOR, st.baseAuditRateBps + st.auditBoostBps),
      slashCount: st.slashCount,
      cleanAuditCount: st.cleanAuditCount,
    };
  }

  addPeer(peerId, baseAuditRateBps = undefined) {
    const id = requireCleanId(peerId, "peerId");
    const st = this.#ensurePeer(id, baseAuditRateBps);
    return this.#snapshotPeer(st);
  }

  addInvite(inviterId, inviteeId) {
    const inviter = requireCleanId(inviterId, "inviterId");
    const invitee = requireCleanId(inviteeId, "inviteeId");
    if (inviter === invitee) {
      throw new Error("kairos-collusion-elevation: peer cannot invite itself");
    }
    if (this.#parents.has(invitee)) {
      throw new Error(`kairos-collusion-elevation: invite parent already exists for "${invitee}"`);
    }
    this.#ensurePeer(inviter);
    this.#ensurePeer(invitee);
    this.#parents.set(invitee, inviter);
    let kids = this.#children.get(inviter);
    if (!kids) {
      kids = [];
      this.#children.set(inviter, kids);
    }
    kids.push(invitee);
  }

  addEdge(peerA, peerB) {
    const a = requireCleanId(peerA, "peerA");
    const b = requireCleanId(peerB, "peerB");
    if (a === b) {
      throw new Error("kairos-collusion-elevation: self-loop edges are not allowed");
    }
    this.#ensurePeer(a);
    this.#ensurePeer(b);
    this.#appendUndirected(a, b);
    this.#appendUndirected(b, a);
  }

  #appendUndirected(from, to) {
    let list = this.#undirected.get(from);
    if (!list) {
      list = [];
      this.#undirected.set(from, list);
    }
    if (!list.includes(to)) {
      list.push(to);
    }
  }

  getParent(peerId) {
    const id = requireCleanId(peerId, "peerId");
    return this.#parents.get(id);
  }

  getChildren(peerId) {
    const id = requireCleanId(peerId, "peerId");
    return [...(this.#children.get(id) ?? [])];
  }

  getNeighbors(peerId) {
    const id = requireCleanId(peerId, "peerId");
    const out = [];
    const seen = new Set();
    const parent = this.#parents.get(id);
    if (parent !== undefined) {
      seen.add(parent);
      out.push(parent);
    }
    const kids = this.#children.get(id);
    if (kids) {
      for (const child of kids) {
        if (!seen.has(child)) {
          seen.add(child);
          out.push(child);
        }
      }
    }
    const undir = this.#undirected.get(id);
    if (undir) {
      for (const nb of undir) {
        if (!seen.has(nb)) {
          seen.add(nb);
          out.push(nb);
        }
      }
    }
    return out;
  }

  peerIds() {
    return [...this.#peers.keys()];
  }

  peerCount() {
    return this.#peers.size;
  }

  getPeerState(peerId) {
    const id = requireCleanId(peerId, "peerId");
    const st = this.#peers.get(id);
    return st ? this.#snapshotPeer(st) : undefined;
  }

  getBoostBps(peerId) {
    const id = requireCleanId(peerId, "peerId");
    const st = this.#peers.get(id);
    return st ? st.auditBoostBps : 0;
  }

  getAuditRateBps(peerId) {
    const id = requireCleanId(peerId, "peerId");
    const st = this.#peers.get(id);
    if (!st) {
      return this.baseAuditRateBps;
    }
    return Math.min(BPS_DENOMINATOR, st.baseAuditRateBps + st.auditBoostBps);
  }

  /**
   * Pure cycle-safe bidirectional BFS up to `min(maxFlagDepth, 30)` hops.
   * Visits neighbors in deterministic order: parent, children (insertion order),
   * then undirected peers (insertion order). Does not mutate peer boost state.
   *
   * @param {string} originId
   * @param {number} [initialBoostBps=this.defaultInitialBoostBps]
   * @returns {Array<{peerId: string, depth: number, boostBps: number}>}
   */
  computeBidirectionalElevation(originId, initialBoostBps = this.defaultInitialBoostBps) {
    const origin = requireCleanId(originId, "originId");
    const targets = [];
    const visited = new Set([origin]);
    const queue = [{ id: origin, depth: 0 }];
    let head = 0;

    while (head < queue.length) {
      const cur = queue[head++];
      if (cur.depth >= this.maxFlagDepth) {
        continue;
      }
      const nextDepth = cur.depth + 1;
      const boostBps = computeHopBoostBps(initialBoostBps, nextDepth, this.maxFlagDepth);
      if (boostBps <= 0) {
        continue;
      }

      const parent = this.#parents.get(cur.id);
      if (parent !== undefined && !visited.has(parent)) {
        visited.add(parent);
        targets.push({ peerId: parent, depth: nextDepth, boostBps });
        queue.push({ id: parent, depth: nextDepth });
      }
      const kids = this.#children.get(cur.id);
      if (kids) {
        for (const child of kids) {
          if (visited.has(child)) continue;
          visited.add(child);
          targets.push({ peerId: child, depth: nextDepth, boostBps });
          queue.push({ id: child, depth: nextDepth });
        }
      }
      const undir = this.#undirected.get(cur.id);
      if (undir) {
        for (const nb of undir) {
          if (visited.has(nb)) continue;
          visited.add(nb);
          targets.push({ peerId: nb, depth: nextDepth, boostBps });
          queue.push({ id: nb, depth: nextDepth });
        }
      }
    }

    return targets;
  }

  /**
   * Applies slash audit elevation to `originId` and all reachable peers within
   * `min(maxFlagDepth, 30)` hops, saturating every peer's boost and effective
   * audit rate cleanly at `BPS_DENOMINATOR` (`10,000 bps`).
   *
   * @param {string} originId
   * @param {number} [initialBoostBps=this.defaultInitialBoostBps]
   */
  applyElevation(originId, initialBoostBps = this.defaultInitialBoostBps) {
    const origin = requireCleanId(originId, "originId");
    if (!Number.isSafeInteger(initialBoostBps) || initialBoostBps < 0) {
      throw new RangeError(
        `kairos-collusion-elevation: initialBoostBps must be a non-negative safe integer (got ${initialBoostBps})`,
      );
    }
    const originPeer = this.#ensurePeer(origin);
    originPeer.slashCount += 1;
    originPeer.auditBoostBps = saturatingAddBps(originPeer.auditBoostBps, initialBoostBps);

    const targets = this.computeBidirectionalElevation(origin, initialBoostBps);
    for (const target of targets) {
      const peer = this.#ensurePeer(target.peerId);
      peer.auditBoostBps = saturatingAddBps(peer.auditBoostBps, target.boostBps);
    }

    return {
      originId: origin,
      initialBoostBps,
      originBoostBpsAfter: originPeer.auditBoostBps,
      originAuditRateBpsAfter: Math.min(
        BPS_DENOMINATOR,
        originPeer.baseAuditRateBps + originPeer.auditBoostBps,
      ),
      propagatedPeers: targets.length,
      targets,
    };
  }

  /**
   * Records a verified clean audit for `peerId`, decaying its elevated audit
   * boost by `decayBps` (default `-250 bps`), clamped cleanly at `0`.
   *
   * @param {string} peerId
   * @param {number} [decayBps=this.cleanDecayBps]
   */
  recordCleanAudit(peerId, decayBps = this.cleanDecayBps) {
    const id = requireCleanId(peerId, "peerId");
    requireBps(decayBps, "decayBps", true);
    const peer = this.#peers.get(id);
    if (!peer) {
      throw new Error(`kairos-collusion-elevation: unknown peer "${id}"`);
    }
    const previousBoostBps = peer.auditBoostBps;
    const nextBoostBps = Math.max(0, previousBoostBps - decayBps);
    peer.auditBoostBps = nextBoostBps;
    peer.cleanAuditCount += 1;
    return {
      peerId: id,
      previousBoostBps,
      decayAppliedBps: previousBoostBps - nextBoostBps,
      auditBoostBpsAfter: nextBoostBps,
      effectiveAuditRateBpsAfter: Math.min(BPS_DENOMINATOR, peer.baseAuditRateBps + nextBoostBps),
    };
  }
}
