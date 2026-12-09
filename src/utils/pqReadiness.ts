/**
 * Pure function: derive aggregate post-quantum readiness from all data sources.
 *
 * Combines TLS profile data, certificate data, and node crypto policy
 * into a single readiness assessment per PQ dimension.
 *
 * This is a pure computation — not a React hook — so callers should
 * wrap it in useMemo to avoid redundant recalculation.
 */

import type {
  ComponentCryptoStatus,
  CertificateInfo,
  NodeCryptoPolicy,
  ReadinessStatus,
} from '@/models/types';
import { aggregateReadiness } from './pqDetection';
import { compareTlsVersions } from './tlsProfiles';

export interface PqReadinessInput {
  components: ComponentCryptoStatus[];
  certificates: CertificateInfo[];
  nodePolicies: NodeCryptoPolicy[];
}

export interface PqReadinessResult {
  /** Overall TLS readiness (green = all on 1.3, yellow = mix, red = below 1.2). */
  tlsReadiness: ReadinessStatus;
  /** Overall ML-KEM readiness across components. */
  mlKemReadiness: ReadinessStatus;
  /** Overall ML-DSA readiness across certificates. */
  mlDsaReadiness: ReadinessStatus;
  /** Count of components with TLS 1.3 as minimum version. */
  tls13Count: number;
  /** Total number of components assessed. */
  totalComponents: number;
  /** Count of components with ML-KEM enabled. */
  mlKemEnabledCount: number;
  /** Count of certificates with ML-DSA signatures. */
  mlDsaCertCount: number;
  /** Total number of certificates assessed. */
  totalCerts: number;
  /** Count of nodes with PQ-enabled crypto policy. */
  pqNodeCount: number;
  /** Total number of nodes. */
  totalNodes: number;
}

export function computePqReadiness(input: PqReadinessInput): PqReadinessResult {
  const { components, certificates, nodePolicies } = input;

  // --- TLS readiness ---
  const tls13Flags = components.map(
    (c) => compareTlsVersions(c.tlsMinVersion, 'TLS1.3') >= 0,
  );
  const tls13Count = tls13Flags.filter(Boolean).length;

  // For TLS readiness we consider a broader view: all on 1.3 is green,
  // all at least 1.2 is yellow, anything below is red.
  let tlsReadiness: ReadinessStatus;
  if (components.length === 0) {
    tlsReadiness = 'unknown';
  } else if (tls13Count === components.length) {
    tlsReadiness = 'ready';
  } else {
    const allAtLeast12 = components.every(
      (c) => compareTlsVersions(c.tlsMinVersion, 'TLS1.2') >= 0,
    );
    tlsReadiness = allAtLeast12 ? 'partial' : 'not-ready';
  }

  // --- ML-KEM readiness ---
  const mlKemFlags = components.map((c) => c.mlKemEnabled);
  const mlKemReadiness = aggregateReadiness(mlKemFlags);
  const mlKemEnabledCount = mlKemFlags.filter(Boolean).length;

  // --- ML-DSA readiness ---
  const mlDsaFlags = certificates.map((c) => c.isPqSignature);
  const mlDsaReadiness = aggregateReadiness(mlDsaFlags);
  const mlDsaCertCount = mlDsaFlags.filter(Boolean).length;

  // --- Node PQ readiness ---
  const pqNodeCount = nodePolicies.filter((n) => n.pqEnabled).length;

  return {
    tlsReadiness,
    mlKemReadiness,
    mlDsaReadiness,
    tls13Count,
    totalComponents: components.length,
    mlKemEnabledCount,
    mlDsaCertCount,
    totalCerts: certificates.length,
    pqNodeCount,
    totalNodes: nodePolicies.length,
  };
}
