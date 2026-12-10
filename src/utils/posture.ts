/**
 * Pure derivation of the posture rollup banner content.
 *
 * The banner replaces the three traffic-light summary cards with one
 * honest statement the winning mockup called "Partially quantum-safe":
 * key exchange (data in transit) may already be quantum-hyphen-safe via
 * hybrid ML-KEM, while certificate authentication is still classical.
 */

import type { CertificateInfo } from '@/models/types';

export type PostureVariant = 'success' | 'info' | 'warning';

export interface PostureSummary {
  /** PatternFly Alert variant for the banner. */
  variant: PostureVariant;
  /** Banner title, e.g. "Partially quantum-safe". */
  title: string;
  /** Key-exchange sentence (data in transit). */
  keyExchangeSentence: string;
  /** Certificate sentence (authentication). */
  signatureSentence: string;
  /** True when the key-exchange counts come from config inference (no
   * live probe data yet) rather than observed handshakes. */
  configuredView: boolean;
}

export interface PostureInput {
  /** Live observation counts; null when the prober has no results. */
  probe: { pqCount: number; total: number } | null;
  /** Config-inference counts from the component table. */
  config: { enabledCount: number; total: number };
  /** Certificate inventory. */
  certs: { pqCount: number; total: number };
}

/** Compute the banner rollup from probe/config/cert counts (pure). */
export function derivePosture(input: PostureInput): PostureSummary {
  const { probe, config, certs } = input;
  const configuredView = probe === null;
  const kex = probe ?? {
    pqCount: config.enabledCount,
    total: config.total,
  };

  const keyExchangeSafe = kex.pqCount > 0;
  const signatureSafe = certs.total > 0 && certs.pqCount === certs.total;

  let variant: PostureVariant;
  let title: string;
  if (keyExchangeSafe && signatureSafe) {
    variant = 'success';
    title = 'Fully quantum-safe';
  } else if (keyExchangeSafe) {
    // Hybrid ML-KEM protects data in transit, but certificate
    // authentication is still classical.
    variant = 'info';
    title = 'Partially quantum-safe';
  } else if (kex.total > 0 || certs.total > 0) {
    variant = 'warning';
    title = 'Not quantum-safe';
  } else {
    // Nothing observed yet — no false certainty either way.
    variant = 'info';
    title = 'Quantum readiness unknown';
  }

  const sourceLabel = probe ? 'observed endpoints' : 'configured components';
  const prefix = probe ? '' : 'configured view: ';
  const kexState =
    kex.pqCount > 0
      ? `ML-KEM hybrid in use on ${kex.pqCount} of ${kex.total} ${sourceLabel}`
      : kex.total > 0
        ? `ML-KEM hybrid not in use (0 of ${kex.total} ${sourceLabel})`
        : `no ${sourceLabel} available yet`;
  const keyExchangeSentence = `${prefix}Key exchange (data in transit): ${kexState}.`;

  const signatureSentence =
    certs.total === 0
      ? 'Certificates (authentication): none in inventory.'
      : `Certificates (authentication): ${certs.pqCount} of ${certs.total} use ML-DSA signatures; the rest are classical.`;

  return {
    variant,
    title,
    keyExchangeSentence,
    signatureSentence,
    configuredView,
  };
}

/** Convenience: count PQ vs total certificates from an inventory. */
export function certCounts(certificates: CertificateInfo[]): {
  pqCount: number;
  total: number;
} {
  return {
    pqCount: certificates.filter((c) => c.isPqSignature).length,
    total: certificates.length,
  };
}
