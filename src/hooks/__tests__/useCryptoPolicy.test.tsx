/**
 * Hook tests for useCryptoPolicy — per-node crypto policy derivation.
 *
 * Only the SDK watch is mocked; the pure inference utils
 * (inferNodePqCrypto, extractNodeRoles, cryptoPolicyEnablesPq) run real,
 * so these tests assert the actual hook glue: osImage → pqKemStatus/Reason,
 * label → roles mapping, and the optional annotation override semantics
 * (the phantom-annotation lesson from the v0.2.x fixes: the annotation is
 * an override only, never assumed to exist).
 */

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, renderHook } from '@testing-library/react';

const store = {
  nodes: [] as NodeFixture[],
  loaded: false,
  error: undefined,
};

vi.mock('@openshift-console/dynamic-plugin-sdk', () => ({
  useK8sWatchResource: vi.fn(() => [store.nodes, store.loaded, store.error]),
}));

import { useCryptoPolicy } from '../useCryptoPolicy';

// RTL auto-cleanup is off (vitest globals:false) — clean up manually.
afterEach(cleanup);

const RHCOS_98 = 'Red Hat Enterprise Linux CoreOS 9.8.20261124-0 (Plow)';
const RHCOS_94 = 'Red Hat Enterprise Linux CoreOS 9.4.20240903.0 (Cortex)';

interface NodeFixture {
  metadata: {
    name: string;
    labels?: Record<string, string>;
    annotations?: Record<string, string>;
  };
  status?: {
    nodeInfo?: {
      osImage?: string;
    };
  };
}

const node = (over: Partial<NodeFixture> = {}): NodeFixture => ({
  metadata: { name: 'node-1' },
  status: { nodeInfo: { osImage: RHCOS_98 } },
  ...over,
});

describe('useCryptoPolicy node derivation', () => {
  beforeEach(() => {
    store.nodes = [];
    store.loaded = true;
    store.error = undefined;
  });

  it('plain node: DEFAULT (assumed), RHCOS 9.8 -> pqKem yes, roles from labels', () => {
    store.nodes = [
      node({
        metadata: {
          name: 'sno-1',
          labels: {
            'node-role.kubernetes.io/control-plane': '',
            'node-role.kubernetes.io/worker': '',
          },
        },
      }),
    ];

    const { result } = renderHook(() => useCryptoPolicy());
    const np = result.current.nodePolicies;

    expect(np).toHaveLength(1);
    expect(np[0]).toMatchObject({
      nodeName: 'sno-1',
      policyLevel: 'DEFAULT (assumed)',
      pqKemStatus: 'yes',
      roles: ['control-plane', 'worker'],
      pqEnabled: true, // OS-derived when no annotation is present
    });
    expect(np[0].pqKemReason).toContain('RHCOS 9.8');
    expect(np[0].subPolicy).toBeUndefined();
  });

  it("annotation override 'FUTURE:+PQ': policy level, subpolicy, pqEnabled", () => {
    store.nodes = [
      node({
        metadata: {
          name: 'edge-1',
          annotations: { 'crypto-dashboard.openshift.io/policy': 'FUTURE:+PQ' },
        },
      }),
    ];

    const { result } = renderHook(() => useCryptoPolicy());
    const np = result.current.nodePolicies[0];

    expect(np).toMatchObject({
      policyLevel: 'FUTURE',
      subPolicy: ':+PQ',
      pqEnabled: true,
    });
    // OS inference still drives pqKemStatus independently of the override.
    expect(np.pqKemStatus).toBe('yes');
  });

  it("annotation override 'FIPS': pqEnabled false while pqKemStatus reflects the OS", () => {
    store.nodes = [
      node({
        metadata: {
          name: 'fips-1',
          annotations: { 'crypto-dashboard.openshift.io/policy': 'FIPS' },
        },
      }),
    ];

    const { result } = renderHook(() => useCryptoPolicy());
    const np = result.current.nodePolicies[0];

    expect(np).toMatchObject({
      policyLevel: 'FIPS',
      pqEnabled: false, // FIPS does not enable the PQ subpolicy by default
    });
    expect(np.subPolicy).toBeUndefined();
    expect(np.pqKemStatus).toBe('yes'); // RHCOS 9.8 baseline, override not a downgrade signal
  });

  it('node without role labels yields empty roles', () => {
    store.nodes = [
      node({ metadata: { name: 'unlabelled-1', labels: { 'kubernetes.io/hostname': 'h' } } }),
    ];

    const { result } = renderHook(() => useCryptoPolicy());
    expect(result.current.nodePolicies[0].roles).toEqual([]);
  });

  it('pqKemStatus follows the OS image across nodes', () => {
    store.nodes = [
      node({ metadata: { name: 'modern' } }), // RHCOS 9.8
      node({
        metadata: { name: 'legacy' },
        status: { nodeInfo: { osImage: RHCOS_94 } },
      }),
      node({
        metadata: { name: 'weird' },
        status: { nodeInfo: { osImage: 'Some Other Linux' } },
      }),
    ];

    const { result } = renderHook(() => useCryptoPolicy());
    const byName = Object.fromEntries(
      result.current.nodePolicies.map((n) => [n.nodeName, n]),
    );

    expect(byName['modern'].pqKemStatus).toBe('yes');
    expect(byName['legacy'].pqKemStatus).toBe('no');
    expect(byName['weird'].pqKemStatus).toBe('unknown');

    // loaded passes straight through the watch.
    store.loaded = false;
    const rerendered = renderHook(() => useCryptoPolicy());
    expect(rerendered.result.current.loaded).toBe(false);
  });
});
