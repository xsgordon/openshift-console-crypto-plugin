/**
 * Top-level hook: aggregates all crypto data sources into a single
 * CryptoDashboardState.
 *
 * This is the single entry point for the dashboard page component.
 */

import { useMemo } from 'react';
import type { CryptoDashboardState } from '@/models/types';
import { useTlsProfiles } from './useTlsProfiles';
import { useCryptoPolicy } from './useCryptoPolicy';
import { useCertificates } from './useCertificates';
import { computePqReadiness } from '@/utils/pqReadiness';

export function useClusterCryptoConfig(): CryptoDashboardState {
  const {
    components,
    loaded: tlsLoaded,
    error: tlsError,
  } = useTlsProfiles();

  const {
    nodePolicies,
    loaded: nodeLoaded,
    error: nodeError,
  } = useCryptoPolicy();

  const {
    certificates,
    loaded: certLoaded,
    error: certError,
  } = useCertificates();

  const loaded = tlsLoaded && nodeLoaded && certLoaded;
  const errors = [tlsError, nodeError, certError].filter(Boolean);

  const readiness = useMemo(
    () =>
      computePqReadiness({
        components,
        certificates,
        nodePolicies,
      }),
    [components, certificates, nodePolicies],
  );

  return {
    components,
    certificates,
    nodePolicies,
    tlsReadiness: readiness.tlsReadiness,
    mlKemReadiness: readiness.mlKemReadiness,
    mlDsaReadiness: readiness.mlDsaReadiness,
    loaded,
    error: errors.length > 0 ? errors.join('; ') : undefined,
  };
}
