/**
 * Hook: watch TLS secrets and parse certificate metadata.
 *
 * Watches kubernetes.io/tls-type secrets in key namespaces and extracts
 * certificate details including signature algorithms for PQ detection.
 *
 * Note: useK8sWatchResource hooks cannot be called conditionally or in
 * loops — each namespace requires its own static hook call.
 */

import { useState, useEffect, useRef, useMemo } from 'react';
import { useK8sWatchResource } from '@openshift-console/dynamic-plugin-sdk';
import type { K8sResourceCommon } from '@openshift-console/dynamic-plugin-sdk';
import type { CertificateInfo } from '@/models/types';
import { SecretModel } from '@/models/resources';
import { parseCertificateBundle } from '@/utils/certParser';
import { computeSecretsFingerprint } from '@/utils/secretFingerprint';

/**
 * Minimal type for the fields we actually read from TLS secrets.
 * Intentionally excludes tls.key — private key material must never
 * be held in React state or rendered in the UI.
 */
interface TlsSecretResource extends K8sResourceCommon {
  type?: string;
  data?: {
    'tls.crt'?: string;
  };
}

const SECRET_GVK = {
  version: SecretModel.apiVersion,
  kind: SecretModel.kind,
};

export function useCertificates(): {
  certificates: CertificateInfo[];
  loaded: boolean;
  error?: string;
} {
  const [certificates, setCertificates] = useState<CertificateInfo[]>([]);
  const [parseError, setParseError] = useState<string | undefined>();

  // --- One static hook per namespace (hooks can't be called in loops) ---

  // Each namespace gets its own static hook call (hooks can't be called
  // in loops). We filter to type=kubernetes.io/tls client-side — the K8s
  // field selector for Secret type is not supported by useK8sWatchResource.

  const [configSecrets, configLoaded, configError] =
    useK8sWatchResource<TlsSecretResource[]>({
      groupVersionKind: SECRET_GVK,
      namespace: 'openshift-config',
      isList: true,
    });

  const [ingressSecrets, ingressLoaded, ingressError] =
    useK8sWatchResource<TlsSecretResource[]>({
      groupVersionKind: SECRET_GVK,
      namespace: 'openshift-ingress',
      isList: true,
    });

  const [etcdSecrets, etcdLoaded, etcdError] =
    useK8sWatchResource<TlsSecretResource[]>({
      groupVersionKind: SECRET_GVK,
      namespace: 'openshift-etcd',
      isList: true,
    });

  const [kubeApiserverSecrets, kubeApiLoaded, kubeApiError] =
    useK8sWatchResource<TlsSecretResource[]>({
      groupVersionKind: SECRET_GVK,
      namespace: 'openshift-kube-apiserver',
      isList: true,
    });

  const [apiserverSecrets, apiLoaded, apiError] =
    useK8sWatchResource<TlsSecretResource[]>({
      groupVersionKind: SECRET_GVK,
      namespace: 'openshift-apiserver',
      isList: true,
    });

  const loaded =
    configLoaded && ingressLoaded && etcdLoaded && kubeApiLoaded && apiLoaded;

  const watchErrors = [
    configError,
    ingressError,
    etcdError,
    kubeApiError,
    apiError,
  ].filter(Boolean);

  // Stabilize the secret list identity using resourceVersion to avoid
  // re-triggering cert parsing on every render.
  const allSecrets = useMemo(() => {
    return [
      ...(configSecrets ?? []),
      ...(ingressSecrets ?? []),
      ...(etcdSecrets ?? []),
      ...(kubeApiserverSecrets ?? []),
      ...(apiserverSecrets ?? []),
    ].filter((s) => s.type === 'kubernetes.io/tls' && s.data?.['tls.crt']);
  }, [
    configSecrets,
    ingressSecrets,
    etcdSecrets,
    kubeApiserverSecrets,
    apiserverSecrets,
  ]);

  // Fingerprint of the last secret dataset that finished parsing AND had its
  // results stored. IMPORTANT: this must only be written AFTER a successful,
  // non-cancelled parse — never before starting one. Recording it up front
  // caused a cold-load bug: the first parse is commonly cancelled mid-flight
  // (a watch websocket event re-triggers the effect while the @peculiar/x509
  // async chunk is still being fetched), and the cancelled run had already
  // marked the fingerprint as done, so every subsequent run skipped parsing
  // and the inventory stayed empty until the hook was remounted (navigate
  // away and back). See DESIGN.md, Certificate Inventory.
  const lastParsedKeyRef = useRef<string>('');

  useEffect(() => {
    if (!loaded) return;

    // Content-based fingerprint: stable across watch churn (new array
    // identities with identical content), changes when data really changes.
    const versionKey = computeSecretsFingerprint(allSecrets);

    // Already parsed and stored for this exact dataset — nothing to do.
    if (versionKey === lastParsedKeyRef.current) return;

    let cancelled = false;

    const parseCerts = async () => {
      try {
        const results: CertificateInfo[] = [];

        for (const secret of allSecrets) {
          const namespace = secret.metadata?.namespace ?? 'unknown';
          const name = secret.metadata?.name ?? 'unknown';
          const certData = secret.data?.['tls.crt'];

          if (certData) {
            const parsed = await parseCertificateBundle(certData, {
              namespace,
              name,
            });
            results.push(...parsed);
          }
        }

        if (!cancelled) {
          setCertificates(results);
          setParseError(undefined);
          // Mark this dataset as complete only now that the results are
          // actually stored. If this run was cancelled, the fingerprint is
          // left stale on purpose so the next effect run re-parses.
          lastParsedKeyRef.current = versionKey;
        }
      } catch (e) {
        if (!cancelled) {
          setParseError(String(e));
        }
      }
    };

    parseCerts();

    return () => {
      cancelled = true;
    };
  }, [loaded, allSecrets]);

  return {
    certificates,
    loaded,
    error:
      watchErrors.length > 0
        ? watchErrors.map(String).join('; ')
        : parseError,
  };
}
