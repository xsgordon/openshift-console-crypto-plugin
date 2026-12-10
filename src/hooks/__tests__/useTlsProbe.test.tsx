/**
 * Hook tests for useTlsProbe — the layer that shipped the "Rescan does
 * nothing" bug (v0.2.4, fixed in eb5bb1a): the trigger condition lived in
 * React refs consumed before the fetch fired, so no request ever carried
 * ?refresh=1. These tests pin the fetch-mode state machine as a
 * regression guard:
 *
 *   - initial mount MUST request a scan (?refresh=1)
 *   - Rescan MUST request a scan again
 *   - polls while running use the plain URL and stop when complete
 *   - failures surface as a visible error, not silence
 */

import type { Mock } from 'vitest';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, renderHook } from '@testing-library/react';
import { useTlsProbe } from '../useTlsProbe';

const PROBE_URL = '/api/plugins/crypto-dashboard/probe/results';

function jsonResponse(payload: Record<string, unknown>) {
  return {
    ok: true,
    status: 200,
    json: () => Promise.resolve(payload),
  };
}

let fetchMock: Mock;

beforeEach(() => {
  fetchMock = vi.fn().mockResolvedValue(
    jsonResponse({ status: 'idle', targetCount: 0, results: [] }),
  );
  vi.stubGlobal('fetch', fetchMock);
  vi.useFakeTimers();
});

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

describe('useTlsProbe fetch-mode state machine', () => {
  it('initial mount requests a scan (regression: v0.2.4 sent no refresh)', async () => {
    fetchMock.mockResolvedValueOnce(
      jsonResponse({ status: 'running', targetCount: 122, results: [] }),
    );

    const { result } = renderHook(() => useTlsProbe());
    await act(async () => {});

    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(fetchMock.mock.calls[0][0]).toBe(`${PROBE_URL}?refresh=1`);
    expect(result.current.scanning).toBe(true);
  });

  it('polls with the plain URL while scanning and stops at complete', async () => {
    fetchMock
      .mockResolvedValueOnce(
        jsonResponse({ status: 'running', targetCount: 5, results: [] }),
      )
      .mockResolvedValueOnce(
        jsonResponse({ status: 'complete', targetCount: 5, results: [{ verdict: 'pq-ready' }] }),
      );

    const { result } = renderHook(() => useTlsProbe());
    await act(async () => {});
    expect(fetchMock).toHaveBeenCalledTimes(1);

    // Advance past POLL_INTERVAL_MS -> plain poll (no scan trigger)
    await act(async () => {
      vi.advanceTimersByTime(2600);
    });
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(fetchMock.mock.calls[1][0]).toBe(PROBE_URL);

    // Scan complete: no further polling
    await act(async () => {
      vi.advanceTimersByTime(10000);
    });
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(result.current.scanning).toBe(false);
    expect(result.current.data?.status).toBe('complete');
  });

  it('Rescan requests a fresh scan (regression: refs swallowed the flag)', async () => {
    fetchMock.mockResolvedValue(
      jsonResponse({ status: 'complete', targetCount: 1, results: [] }),
    );

    const { result, rerender } = renderHook(() => useTlsProbe());
    await act(async () => {});
    expect(fetchMock.mock.calls[0][0]).toBe(`${PROBE_URL}?refresh=1`);

    await act(async () => {
      result.current.rescan();
    });
    // React state-driven fetch: the second call must carry ?refresh=1
    expect(fetchMock.mock.calls[1][0]).toBe(`${PROBE_URL}?refresh=1`);
    expect(result.current.scanning).toBe(false); // already complete in mock
    void rerender;
  });

  it('fetch failures surface as an error, not silence', async () => {
    fetchMock.mockRejectedValueOnce(new TypeError('Failed to fetch'));

    const { result } = renderHook(() => useTlsProbe());
    await act(async () => {});

    expect(result.current.error).toMatch(/TLS scanner unavailable/);
    expect(result.current.scanning).toBe(false);
  });
});
