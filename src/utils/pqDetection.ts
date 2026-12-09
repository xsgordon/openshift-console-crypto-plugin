/**
 * Post-quantum algorithm detection utilities.
 *
 * Determines whether a given TLS configuration, certificate, or node
 * crypto policy supports ML-KEM (key encapsulation) or ML-DSA (signatures).
 */

import type { ReadinessStatus } from '@/models/types';
import {
  ML_KEM_KEY_EXCHANGE_GROUPS,
  ML_DSA_SIGNATURE_NAMES,
  ML_DSA_OIDS,
  ML_KEM_OIDS,
  CRYPTO_POLICY_PQ_SUPPORT,
} from './constants';

/**
 * Check whether any of the given cipher suites or key-exchange groups
 * include an ML-KEM hybrid group.
 */
export function detectMlKemInCipherConfig(
  ciphers: string[],
): { available: boolean; enabled: boolean } {
  const lowerCiphers = ciphers.map((c) => c.toLowerCase());
  const lowerGroups = ML_KEM_KEY_EXCHANGE_GROUPS.map((g) => g.toLowerCase());

  const available = lowerCiphers.some((c) =>
    lowerGroups.some((g) => c.includes(g)),
  );

  // If the group is listed in the config, it's both available and enabled
  return { available, enabled: available };
}

/**
 * Check whether a certificate signature algorithm is ML-DSA.
 */
export function isMlDsaSignature(algorithmName: string, oid?: string): boolean {
  if (oid && ML_DSA_OIDS[oid]) return true;
  const upper = algorithmName.toUpperCase().replace(/[-_\s]/g, '');
  return ML_DSA_SIGNATURE_NAMES.some(
    (name) => upper.includes(name.toUpperCase().replace(/[-_\s]/g, '')),
  );
}

/**
 * Check whether a key/certificate uses ML-KEM.
 */
export function isMlKemKey(algorithmName: string, oid?: string): boolean {
  if (oid && ML_KEM_OIDS[oid]) return true;
  const upper = algorithmName.toUpperCase().replace(/[-_\s]/g, '');
  return upper.includes('MLKEM') || upper.includes('KYBER');
}

/**
 * Determine whether a RHEL/CoreOS crypto policy level enables PQ algorithms.
 */
export function cryptoPolicyEnablesPq(policyLevel: string): boolean {
  // Exact match first
  if (policyLevel in CRYPTO_POLICY_PQ_SUPPORT) {
    return CRYPTO_POLICY_PQ_SUPPORT[policyLevel];
  }
  // Check for :+PQ sub-policy modifier
  if (policyLevel.includes(':+PQ') || policyLevel.includes(':PQ-TRANSITION')) {
    return true;
  }
  return false;
}

/**
 * Compute an aggregate readiness status from a list of boolean flags.
 *
 * - All true → "ready"
 * - Some true → "partial"
 * - None true → "not-ready"
 * - Empty list → "unknown"
 */
export function aggregateReadiness(flags: boolean[]): ReadinessStatus {
  if (flags.length === 0) return 'unknown';
  const trueCount = flags.filter(Boolean).length;
  if (trueCount === flags.length) return 'ready';
  if (trueCount > 0) return 'partial';
  return 'not-ready';
}
