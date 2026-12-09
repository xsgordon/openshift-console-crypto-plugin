/**
 * Hook: watch TLS secrets and parse certificate metadata.
 *
 * Watches kubernetes.io/tls-type secrets in key namespaces and extracts
 * certificate details including signature algorithms for PQ detection.
 */

import { useState, useEffect } from 'react';
import { useK8sWatchResource } from '@openshift-console/dynamic-plugin-sdk';
import type { K8sResourceCommon } from '@openshift-console/dynamic-plugin-sdk';
import type { CertificateInfo } from '@/models/types';
import { SecretModel } from '@/models/resources';
import { parseCertificateBundle } from '@/utils/certParser';

/** Namespaces to scan for TLS secrets. These contain cluster-critical certs. */
const WATCHED_NAMESPACES = [
  'openshift-config',
  'openshift-ingress',
  'openshift-etcd',
  'openshift-kube-apiserver',
  'openshift-apiserver',
];

interface SecretResource extends K8sResourceCommon {
  type?: string;
  data?: {
    'tls.crt'?: string;
    'tls.key'?: string;
  };
}

export function useCertificates(): {
  certificates: CertificateInfo[];
  loaded: boolean;
  error?: string;
} {
  const [certificates, setCertificates] = useState<CertificateInfo[]>([]);
  const [parseError, setParseError] = useState<string | undefined>();

  // Watch TLS secrets in openshift-config (custom serving certs)
  const [configSecrets, configLoaded, configError] =
    useK8sWatchResource<SecretResource[]>({
      groupVersionKind: {
        version: SecretModel.apiVersion,
        kind: SecretModel.kind,
      },
      namespace: 'openshift-config',
      isList: true,
    });

  // Watch TLS secrets in openshift-ingress (router certs)
  const [ingressSecrets, ingressLoaded, ingressError] =
    useK8sWatchResource<SecretResource[]>({
      groupVersionKind: {
        version: SecretModel.apiVersion,
        kind: SecretModel.kind,
      },
      namespace: 'openshift-ingress',
      isList: true,
    });

  const loaded = configLoaded && ingressLoaded;
  const watchError = [configError, ingressError].filter(Boolean);

  // Parse certificates whenever the secrets change
  useEffect(() => {
    if (!loaded) return;

    const allSecrets = [
      ...(configSecrets ?? []),
      ...(ingressSecrets ?? []),
    ].filter((s) => s.type === 'kubernetes.io/tls' && s.data?.['tls.crt']);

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

        setCertificates(results);
        setParseError(undefined);
      } catch (e) {
        setParseError(String(e));
      }
    };

    parseCerts();
  }, [loaded, configSecrets, ingressSecrets]);

  return {
    certificates,
    loaded,
    error:
      watchError.length > 0
        ? watchError.map(String).join('; ')
        : parseError,
  };
}
