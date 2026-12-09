/**
 * Pure helpers for the live TLS probe results.
 *
 * The prober sidecar answers with raw verdicts; these helpers summarize
 * and order them for display without any I/O, so they are testable.
 */

import type { TlsProbeTarget, TlsProbeVerdict } from '@/models/types';

export interface ProbeSummary {
  total: number;
  pqReady: number;
  modernTls13: number;
  /** Endpoints that still accept TLS 1.2 — the user-facing headline. */
  legacyTls12: number;
  unreachable: number;
  /** True when any endpoint still accepts TLS 1.2. */
  hasLegacy: boolean;
}

/** Display order: worst findings first, healthy endpoints last. */
const VERDICT_RANK: Record<TlsProbeVerdict, number> = {
  'legacy-tls12': 0,
  'tls12-only': 1,
  unreachable: 2,
  'not-tls': 3,
  'modern-tls13': 4,
  'pq-ready': 5,
};

export function summarizeProbe(results: TlsProbeTarget[]): ProbeSummary {
  const legacy = results.filter(
    (r) => r.verdict === 'legacy-tls12' || r.verdict === 'tls12-only',
  ).length;
  return {
    total: results.length,
    pqReady: results.filter((r) => r.verdict === 'pq-ready').length,
    modernTls13: results.filter((r) => r.verdict === 'modern-tls13').length,
    legacyTls12: legacy,
    unreachable: results.filter((r) => r.verdict === 'unreachable').length,
    hasLegacy: legacy > 0,
  };
}

/** Sort probe results worst-first for the results table. */
export function orderProbeResults(results: TlsProbeTarget[]): TlsProbeTarget[] {
  return [...results].sort(
    (a, b) =>
      (VERDICT_RANK[a.verdict] ?? 99) - (VERDICT_RANK[b.verdict] ?? 99) ||
      a.id.localeCompare(b.id),
  );
}
