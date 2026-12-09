/**
 * Utility: stable content fingerprint for a list of watched Kubernetes
 * resources.
 *
 * The fingerprint is built from namespace/name/resourceVersion triples —
 * deliberately independent of array identity. The console SDK's
 * `useK8sWatchResource` emits a new array reference on every websocket
 * event even when the relevant content is unchanged, so consumers that
 * deduplicate work on this fingerprint stay quiet across watch churn
 * while still re-running when data actually changes.
 */

interface Fingerprintable {
  metadata?: {
    namespace?: string;
    name?: string;
    resourceVersion?: string;
  };
}

export function computeSecretsFingerprint<
  T extends Fingerprintable,
>(secrets: T[]): string {
  return secrets
    .map(
      (s) =>
        `${s.metadata?.namespace}/${s.metadata?.name}@${s.metadata?.resourceVersion}`,
    )
    .sort()
    .join(',');
}
