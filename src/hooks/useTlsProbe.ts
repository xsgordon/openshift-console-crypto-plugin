/**
 * Hook: drive the live TLS liveness scan via the tls-prober sidecar.
 *
 * The browser cannot perform raw TLS handshakes, so the plugin asks the
 * in-cluster prober sidecar: GET /api/plugins/crypto-dashboard/probe/results
 * (console proxy -> plugin nginx /probe/ -> sidecar :8080). The first load
 * triggers a scan via ?refresh=1 when the sidecar has never scanned; while
 * a scan runs, results are polled until completion; the Rescan button
 * re-triggers. Fetches use the console's authenticated session
 * (consoleFetchJSON), so only signed-in console users can read or trigger
 * scans.
 */

import { useEffect, useRef, useState } from 'react';
import { consoleFetchJSON } from '@openshift-console/dynamic-plugin-sdk';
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

  // Self-refreshing fetch loop driver.
  const [pollTick, setPollTick] = useState(0);
  const triggeredRef = useRef(false);
  const rescanRef = useRef(false);

  useEffect(() => {
    let cancelled = false;

    (async () => {
      const wantsRefresh = rescanRef.current || !triggeredRef.current;
      triggeredRef.current = true;
      rescanRef.current = false;
      const url = wantsRefresh ? `${PROBE_URL}?refresh=1` : PROBE_URL;
      try {
        const json = (await consoleFetchJSON(url)) as TlsProbeStatus;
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
  }, [pollTick]);

  // While a scan is running, schedule the next poll.
  useEffect(() => {
    if (data?.status !== 'running') return;
    const timer = setTimeout(() => setPollTick((n) => n + 1), POLL_INTERVAL_MS);
    return () => clearTimeout(timer);
  }, [data]);

  const rescan = () => {
    rescanRef.current = true;
    setScanning(true);
    setPollTick((n) => n + 1);
  };

  return { data, scanning, error, rescan };
}
