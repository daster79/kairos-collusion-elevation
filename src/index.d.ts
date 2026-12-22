// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Kairos Collusion Elevation Contributors

/** 100.00% expressed in basis points (saturation ceiling for boosts and audit rates). */
export declare const BPS_DENOMINATOR: number;

/** Default bidirectional BFS containment horizon (hops 1..3 receive 50% / 25% / 12.5%; hop 4 = 0). */
export declare const DEFAULT_MAX_FLAG_DEPTH: number;

/** Default initial slash boost in basis points (+25.00% on origin; +12.50% / +6.25% / +3.12% on hops 1..3). */
export declare const DEFAULT_INITIAL_BOOST_BPS: number;

/** Default per-clean-audit boost decay in basis points (-2.50% per clean verified job). */
export declare const DEFAULT_CLEAN_DECAY_BPS: number;

/** Default graduated peer baseline audit rate in basis points (8.00%). */
export declare const DEFAULT_BASE_AUDIT_RATE_BPS: number;

/** Maximum trimmed UTF-8 byte length for peer identifiers. */
export declare const MAX_PEER_ID_LEN: number;

export interface CollusionAuditGraphOptions {
  /** Maximum BFS propagation depth (default: 3; internally capped at 30 by shift-wrap immunity). */
  maxFlagDepth?: number;
  /** Default initial slash boost in basis points in [1, 10000] (default: 2500). */
  defaultInitialBoostBps?: number;
  /** Default clean-audit boost decay in basis points in [1, 10000] (default: 250). */
  cleanDecayBps?: number;
  /** Default baseline audit rate in basis points in [0, 10000] (default: 800). */
  baseAuditRateBps?: number;
}

export interface ElevationTarget {
  readonly peerId: string;
  readonly depth: number;
  readonly boostBps: number;
}

export interface PeerElevationState {
  readonly peerId: string;
  readonly baseAuditRateBps: number;
  readonly auditBoostBps: number;
  readonly effectiveAuditRateBps: number;
  readonly slashCount: number;
  readonly cleanAuditCount: number;
}

export interface ElevationApplication {
  readonly originId: string;
  readonly initialBoostBps: number;
  readonly originBoostBpsAfter: number;
  readonly originAuditRateBpsAfter: number;
  readonly propagatedPeers: number;
  readonly targets: readonly ElevationTarget[];
}

export interface CleanDecayResult {
  readonly peerId: string;
  readonly previousBoostBps: number;
  readonly decayAppliedBps: number;
  readonly auditBoostBpsAfter: number;
  readonly effectiveAuditRateBpsAfter: number;
}

/**
 * Computes `floor(initialBoostBps / 2^depth)` for `1 <= depth <= min(maxFlagDepth, 30)`,
 * returning `0` otherwise (providing unconditional shift-wrap immunity at `depth >= 31`).
 */
export declare function computeHopBoostBps(
  initialBoostBps: number,
  depth: number,
  maxFlagDepth?: number,
): number;

export declare class CollusionAuditGraph {
  readonly maxFlagDepth: number;
  readonly defaultInitialBoostBps: number;
  readonly cleanDecayBps: number;
  readonly baseAuditRateBps: number;

  constructor(options?: CollusionAuditGraphOptions | null);

  addPeer(peerId: string, baseAuditRateBps?: number): PeerElevationState;
  addInvite(inviterId: string, inviteeId: string): void;
  addEdge(peerA: string, peerB: string): void;

  getParent(peerId: string): string | undefined;
  getChildren(peerId: string): string[];
  getNeighbors(peerId: string): string[];
  peerIds(): string[];
  peerCount(): number;
  getPeerState(peerId: string): PeerElevationState | undefined;
  getBoostBps(peerId: string): number;
  getAuditRateBps(peerId: string): number;

  computeBidirectionalElevation(
    originId: string,
    initialBoostBps?: number,
  ): ElevationTarget[];

  applyElevation(
    originId: string,
    initialBoostBps?: number,
  ): ElevationApplication;

  recordCleanAudit(
    peerId: string,
    decayBps?: number,
  ): CleanDecayResult;
}
