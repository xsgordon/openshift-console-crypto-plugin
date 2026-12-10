/**
 * Pure certificate expiry and algorithm-distribution helpers.
 *
 * `now` is a parameter (epoch ms) so tests are deterministic; renderers
 * may pass Date.now(). Expiry thresholds: within 30 days (inclusive) is
 * "expiring", within 90 is "soon", negative is "expired" — sorted with
 * the most urgent first, so an admin sees the ones needing rotation at
 * the top of the inventory.
 */

import type { CertificateInfo } from '@/models/types';

export type CertExpiryState = 'expired' | 'expiring' | 'soon' | 'ok';

export interface CertWithExpiry {
  cert: CertificateInfo;
  /** Whole days until notAfter (negative = already expired). */
  daysRemaining: number;
  expiryState: CertExpiryState;
}

const DAY_MS = 24 * 60 * 60 * 1000;

export function classifyExpiry(daysRemaining: number): CertExpiryState {
  if (daysRemaining < 0) return 'expired';
  if (daysRemaining <= 30) return 'expiring';
  if (daysRemaining <= 90) return 'soon';
  return 'ok';
}

/** Annotate certificates with expiry state and sort most urgent first. */
export function certificatesWithExpiry(
  certs: CertificateInfo[],
  nowMs: number,
): CertWithExpiry[] {
  const annotated = certs.map((cert) => {
    const daysRemaining = Math.floor(
      (new Date(cert.notAfter).getTime() - nowMs) / DAY_MS,
    );
    return { cert, daysRemaining, expiryState: classifyExpiry(daysRemaining) };
  });

  const rank: Record<CertExpiryState, number> = {
    expired: 0,
    expiring: 1,
    soon: 2,
    ok: 3,
  };
  return annotated.sort(
    (a, b) =>
      rank[a.expiryState] - rank[b.expiryState] ||
      a.daysRemaining - b.daysRemaining,
  );
}

export type AlgorithmFamily = 'ML-DSA' | 'RSA' | 'ECDSA' | 'other';

export interface AlgorithmCount {
  family: AlgorithmFamily;
  count: number;
}

/** Group certificates by signature-algorithm family, largest count first
 * (ties broken alphabetically so the render is deterministic). */
export function signatureAlgorithmDistribution(
  certs: CertificateInfo[],
): AlgorithmCount[] {
  const counts = new Map<AlgorithmFamily, number>();
  for (const cert of certs) {
    const upper = cert.signatureAlgorithm.toUpperCase().replace(/[-_\s]/g, '');
    const family: AlgorithmFamily = upper.includes('MLDSA')
      ? 'ML-DSA'
      : upper.includes('RSA')
        ? 'RSA'
        : upper.includes('ECDSA')
          ? 'ECDSA'
          : 'other';
    counts.set(family, (counts.get(family) ?? 0) + 1);
  }
  return Array.from(counts.entries())
    .map(([family, count]) => ({ family, count }))
    .sort(
      (a, b) => b.count - a.count || a.family.localeCompare(b.family),
    );
}
