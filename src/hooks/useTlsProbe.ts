/**
 * Hook: drive the live TLS liveness scan via the tls-prober sidecar.
 *
 * The browser cannot perform raw TLS handshakes, so the plugin asks the
 * in-cluster prober sidecar: GET /api/plugins/crypto-dashboard/probe/results
 * (console proxy -> plugin nginx /probe/ -> sidecar :8080).
 *
 * Trigger contract (v0.2.4, after the "panel shows nothing" bug): the
 * decision to START a scan is server-authoritative — the prober starts one
 * by itself when no scan has ever run — so a stuck or racing client can no
 * longer wedge the panel. On the client, fetch mode is carried in plain
 * React state (no refs): the initial load and each Rescan click request
 * ?refresh=1; polls while scanning use the plain URL. Fetches use the
 * native fetch API with same-origin credentials (the console session
 * authorizes the console-proxy path); no dependency on console runtime
 * utility exports, which vary by console build.
 */

import { useEffect, useState } from 'react';
import type { TlsProbeStatus } from '@/models/types';

const PROBE_URL = '/api/plugins/crypto-dashboard/probe/results';
const POLL_INTERVAL_MS = 2500;

export function useTlsProbe(): {
  data: TlsProbeStatus | null;
  scanning: boolean;
  error?: string;
  rescan: () => void;
} {
  const [data, setData] = useState<TlsProbeStatus | null>(null);
  const [error, setError] = useState<string | undefined>();
  const [scanning, setScanning] = useState(false);

  // Fetch loop driver: refresh=true means "start a scan" (?refresh=1).
  // The initial value requests a scan on first load. Plain-state (not refs)
  // so the effect always reads the mode deterministically.
  const [poll, setPoll] = useState<{ tick: number; refresh: boolean }>({
    tick: 0,
    refresh: true,
  });

  useEffect(() => {
    let cancelled = false;

    (async () => {
      const url = poll.refresh ? `${PROBE_URL}?refresh=1` : PROBE_URL;
      try {
        const resp = await fetch(url, {
          credentials: 'same-origin',
          headers: { Accept: 'application/json' },
        });
        if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
        const json = (await resp.json()) as TlsProbeStatus;
        if (cancelled) return;
        setData(json);
        setScanning(json.status === 'running');
        setError(undefined);
      } catch (e) {
        if (cancelled) return;
        setError(
          `TLS scanner unavailable (${String(e)}) — the prober sidecar may still be starting`,
        );
        setScanning(false);
      }
    })();

    return () => {
      cancelled = true;
    };
  }, [poll]);

  // While a scan is running, schedule the next poll (plain fetch).
  useEffect(() => {
    if (data?.status !== 'running') return;
    const timer = setTimeout(
      () => setPoll((p) => ({ tick: p.tick + 1, refresh: false })),
      POLL_INTERVAL_MS,
    );
    return () => clearTimeout(timer);
  }, [data]);

  const rescan = () => {
    setScanning(true);
    setPoll((p) => ({ tick: p.tick + 1, refresh: true }));
  };

  return { data, scanning, error, rescan };
}
