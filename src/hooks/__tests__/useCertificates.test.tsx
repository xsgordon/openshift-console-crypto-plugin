/**
 * Hook tests for useCertificates — the layer that shipped the cold-load
 * "empty certificate inventory" bug (fixed in 409bbb4): the dataset
 * fingerprint was recorded BEFORE the async parse completed, so a parse
 * cancelled by watch churn (new array identity, identical content) left
 * the fingerprint marked as done and every later run skipped — the
 * inventory stayed empty until a page revisit.
 *
 * The interleaving is driven deterministically with a controllable parse
 * promise and rerender-based watch updates:
 *
 *   - identity churn mid-parse MUST re-parse and MUST store the live
 *     parse's results (regression: the old code skipped and stayed empty)
 *   - a completed dataset MUST NOT re-parse on further identity churn
 */

import { beforeEach, describe, expect, it, vi } from 'vitest';
import { act, renderHook } from '@testing-library/react';

const store = {
  data: [] as unknown[],
  loaded: false,
  error: undefined as unknown,
};

vi.mock('@openshift-console/dynamic-plugin-sdk', () => ({
  // Namespace-aware: only the openshift-config watch carries the fixture
  // secret, so the merged allSecrets list contains exactly one entry and
  // parse counts are deterministic (the other four namespaces get []).
  useK8sWatchResource: vi.fn((opts: { namespace?: string }) =>
    opts?.namespace === 'openshift-config'
      ? [store.data, store.loaded, store.error]
      : [[], store.loaded, store.error],
  ),
}));

let parseDeferreds: Array<{ resolve: (v: unknown[]) => void }> = [];
const parseMock = vi.fn().mockImplementation(() => {
  return new Promise((resolve) => {
    parseDeferreds.push({ resolve });
  });
});

vi.mock('@/utils/certParser', () => ({
  parseCertificateBundle: (...args: unknown[]) => parseMock(...args),
}));

// Import after the mocks are registered.
import { useCertificates } from '../useCertificates';

const tlsSecret = (name: string, rv: string) => ({
  apiVersion: 'v1',
  kind: 'Secret',
  metadata: { namespace: 'openshift-config', name, resourceVersion: rv },
  type: 'kubernetes.io/tls',
  data: { 'tls.crt': 'TlM=' },
});

function setWatch(data: unknown[]) {
  // New array identity every call — mirrors the real SDK, which re-emits
  // a fresh reference on every websocket event even for identical content.
  store.data = data;
  store.loaded = true;
}

describe('useCertificates parse lifecycle', () => {
  beforeEach(() => {
    store.data = [];
    store.loaded = false;
    parseDeferreds = [];
    parseMock.mockClear();
  });

  it('identity churn mid-parse re-parses (regression: 409bbb4 skip-forever)', async () => {
    setWatch([tlsSecret('foo', '100')]);

    const { result, rerender } = renderHook(() => useCertificates());

    // First effect run started parse A.
    expect(parseMock).toHaveBeenCalledTimes(1);

    // Mid-parse, the watch re-emits identical content under a NEW array
    // identity. The effect cleanup cancels parse A...
    setWatch([tlsSecret('foo', '100')]);
    act(() => {
      rerender();
    });

    // ...and because the cancelled parse never marked the fingerprint
    // complete, parse B starts. This is the regression line: the old
    // fingerprint-before-parse code skipped here and the inventory stayed
    // empty until the user navigated away and back.
    expect(parseMock).toHaveBeenCalledTimes(2);

    // The cancelled parse's results are discarded even though they resolve.
    await act(async () => {
      parseDeferreds[0].resolve([{ subject: 'CN=stale' }]);
    });
    expect(result.current.certificates).toEqual([]);

    // The live parse's results are stored and the fingerprint recorded.
    await act(async () => {
      parseDeferreds[1].resolve([{ subject: 'CN=fresh' }]);
    });
    expect(result.current.certificates).toEqual([{ subject: 'CN=fresh' }]);
  });

  it('a completed dataset is not re-parsed on further identity churn', async () => {
    setWatch([tlsSecret('foo', '100')]);

    const { result, rerender } = renderHook(() => useCertificates());
    expect(parseMock).toHaveBeenCalledTimes(1);

    await act(async () => {
      parseDeferreds[0].resolve([{ subject: 'CN=fresh' }]);
    });
    expect(result.current.certificates).toEqual([{ subject: 'CN=fresh' }]);

    // Same content, new identity — the fingerprint guard suppresses the
    // re-parse (this is the anti-storm half of the same contract).
    setWatch([tlsSecret('foo', '100')]);
    act(() => {
      rerender();
    });
    await act(async () => {});

    expect(parseMock).toHaveBeenCalledTimes(1);
    expect(result.current.certificates).toEqual([{ subject: 'CN=fresh' }]);
  });
});
