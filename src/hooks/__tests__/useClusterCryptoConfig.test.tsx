/**
 * Hook tests for useClusterCryptoConfig — the aggregation glue.
 *
 * The three sub-hooks are mocked; applyMlKemInference and
 * computePqReadiness run REAL, so this doubles as an integration
 * assertion of the composition contract that shipped two bugs before
 * hooks were tested: raw TLS rows + node facts must come out the other
 * end with ML-KEM inference applied, and readiness aggregates must
 * match computePqReadiness's real outputs.
 *
 * Fixture mirrors the pre-5.0-default shape of the validation cluster:
 * apiserver on Modern (min TLS 1.3) and an ingress row provisioning-era
 * shape (min TLS 1.2), on an RHCOS 9.8 node — partial vs enforced
 * readiness must differ exactly on the TLS-minimum distinction.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, renderHook } from '@testing-library/react';
import type { ComponentCryptoStatus, NodeCryptoPolicy } from '@/models/types';

const tlsState: {
  components: ComponentCryptoStatus[];
  loaded: boolean;
  error?: string;
} = { components: [], loaded: true };

const nodeState: {
  nodePolicies: NodeCryptoPolicy[];
  loaded: boolean;
  error?: string;
} = { nodePolicies: [], loaded: true };

const certState: {
  certificates: unknown[];
  loaded: boolean;
  error?: string;
} = { certificates: [], loaded: true };

vi.mock('../useTlsProfiles', () => ({
  useTlsProfiles: () => ({
    components: tlsState.components,
    loaded: tlsState.loaded,
    error: tlsState.error,
  }),
}));

vi.mock('../useCryptoPolicy', () => ({
  useCryptoPolicy: () => ({
    nodePolicies: nodeState.nodePolicies,
    loaded: nodeState.loaded,
    error: nodeState.error,
  }),
}));

vi.mock('../useCertificates', () => ({
  useCertificates: () => ({
    certificates: certState.certificates,
    loaded: certState.loaded,
    error: certState.error,
  }),
}));

import { useClusterCryptoConfig } from '../useClusterCryptoConfig';

// RTL auto-cleanup is off (vitest globals:false) — clean up manually.
afterEach(cleanup);

const rawComponent = (over: Partial<ComponentCryptoStatus>): ComponentCryptoStatus => ({
  name: 'x',
  component: 'apiserver',
  tlsMinVersion: 'TLS1.3',
  tlsMaxVersion: 'TLS1.3',
  cipherSuites: [],
  mlKemAvailable: false,
  mlKemEnabled: false,
  mlDsaAvailable: false,
  mlDsaEnabled: false,
  pqReadiness: 'not-ready',
  ...over,
});

const SNO_NODE: NodeCryptoPolicy = {
  nodeName: 'sno-1',
  policyLevel: 'DEFAULT (assumed)',
  roles: ['control-plane', 'master', 'worker'],
  osImage: 'Red Hat Enterprise Linux CoreOS 9.8.20261124-0 (Plow)',
  pqKemStatus: 'yes',
  pqKemReason: 'RHCOS 9.8 ships OpenSSL 3.5+; DEFAULT policy enables ML-KEM hybrid TLS 1.3 groups',
  pqEnabled: true,
};

describe('useClusterCryptoConfig aggregation', () => {
  beforeEach(() => {
    tlsState.components = [
      rawComponent({
        name: 'API Server',
        component: 'apiserver',
        notes: 'TLS profile: Modern',
      }),
      rawComponent({
        name: 'Ingress: default',
        component: 'ingress',
        tlsMinVersion: 'TLS1.2',
        notes: 'Using platform default profile (Intermediate)',
      }),
    ];
    tlsState.loaded = true;
    tlsState.error = undefined;
    nodeState.nodePolicies = [SNO_NODE];
    nodeState.loaded = true;
    nodeState.error = undefined;
    certState.certificates = [];
    certState.loaded = true;
    certState.error = undefined;
  });

  it('applies ML-KEM inference to raw components: enforced vs partial on the TLS-minimum distinction', () => {
    const { result } = renderHook(() => useClusterCryptoConfig());
    const byKey = Object.fromEntries(
      result.current.components.map((c) => [c.component, c]),
    );

    const apiserver = byKey['apiserver'];
    expect(apiserver.mlKemEnabled).toBe(true);
    expect(apiserver.pqReadiness).toBe('ready'); // min TLS 1.3 -> enforced
    expect(apiserver.notes).toContain('TLS profile: Modern');
    expect(apiserver.notes).toContain('ML-KEM:');

    const ingress = byKey['ingress'];
    expect(ingress.mlKemEnabled).toBe(true);
    expect(ingress.pqReadiness).toBe('partial'); // min TLS 1.2 -> offered, not enforced
    expect(ingress.notes).toContain('ML-KEM:');
  });

  it('readiness aggregates match computePqReadiness real outputs', () => {
    const { result } = renderHook(() => useClusterCryptoConfig());

    // TLS: one component at min 1.3, one at min 1.2 -> neither all-1.3
    // nor below-1.2 -> 'partial' by the real aggregate.
    expect(result.current.tlsReadiness).toBe('partial');
    // ML-KEM: both components inferred enabled -> all true -> 'ready'.
    expect(result.current.mlKemReadiness).toBe('ready');
    // ML-DSA: zero certificates -> aggregateReadiness([]) -> 'unknown'
    // (empty is unknown, not not-ready — verified in computePqReadiness).
    expect(result.current.mlDsaReadiness).toBe('unknown');
  });

  it('loaded is the AND of the three sub-hooks', () => {
    const loaded = renderHook(() => useClusterCryptoConfig());
    expect(loaded.result.current.loaded).toBe(true);

    certState.loaded = false;
    const partial = renderHook(() => useClusterCryptoConfig());
    expect(partial.result.current.loaded).toBe(false);
  });

  it('joined error contains every sub-hook error', () => {
    tlsState.error = 'tls watch failed';
    nodeState.error = 'node watch failed';

    const { result } = renderHook(() => useClusterCryptoConfig());
    expect(result.current.error).toContain('tls watch failed');
    expect(result.current.error).toContain('node watch failed');
  });
});
