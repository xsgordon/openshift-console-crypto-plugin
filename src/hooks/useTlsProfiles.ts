/**
 * Hook: watch OpenShift TLS security profiles across cluster components.
 *
 * Returns the TLS configuration for the API server, ingress controllers,
 * and kubelet configs as ComponentCryptoStatus entries.
 *
 * NOTE: the mlKem* / pqReadiness fields this hook sets hold only the RAW
 * cipher-suite scan result. That scan cannot see ML-KEM hybrid groups
 * (they are TLS 1.3 named groups, and the tlsSecurityProfile API only
 * exposes cipher suites). The final values are derived from node OS facts
 * by applyMlKemInference() in useClusterCryptoConfig.
 */

import { useK8sWatchResource } from '@openshift-console/dynamic-plugin-sdk';
import type { K8sResourceCommon } from '@openshift-console/dynamic-plugin-sdk';
import type { ComponentCryptoStatus } from '@/models/types';
import {
  APIServerModel,
  IngressControllerModel,
  KubeletConfigModel,
  EtcdModel,
} from '@/models/resources';
import type { APIServerResource, IngressControllerResource } from '@/models/resources';
import { resolveTlsVersions } from '@/utils/tlsProfiles';
import { detectMlKemInCipherConfig } from '@/utils/pqDetection';

export function useTlsProfiles(): {
  components: ComponentCryptoStatus[];
  loaded: boolean;
  error?: string;
} {
  // --- API Server (cluster singleton named "cluster") ---
  const [apiServer, apiLoaded, apiError] = useK8sWatchResource<APIServerResource>({
    groupVersionKind: {
      group: APIServerModel.apiGroup,
      version: APIServerModel.apiVersion,
      kind: APIServerModel.kind,
    },
    name: 'cluster',
  });

  // --- Ingress Controllers ---
  const [ingressControllers, icLoaded, icError] = useK8sWatchResource<
    IngressControllerResource[]
  >({
    groupVersionKind: {
      group: IngressControllerModel.apiGroup,
      version: IngressControllerModel.apiVersion,
      kind: IngressControllerModel.kind,
    },
    namespace: 'openshift-ingress-operator',
    isList: true,
  });

  // --- Kubelet Configs ---
  const [kubeletConfigs, kcLoaded, kcError] = useK8sWatchResource<K8sResourceCommon[]>({
    groupVersionKind: {
      group: KubeletConfigModel.apiGroup,
      version: KubeletConfigModel.apiVersion,
      kind: KubeletConfigModel.kind,
    },
    isList: true,
  });

  // --- Etcd ---
  const [etcd, etcdLoaded, etcdError] = useK8sWatchResource<K8sResourceCommon>({
    groupVersionKind: {
      group: EtcdModel.apiGroup,
      version: EtcdModel.apiVersion,
      kind: EtcdModel.kind,
    },
    name: 'cluster',
  });

  const loaded = apiLoaded && icLoaded && kcLoaded && etcdLoaded;
  const errors = [apiError, icError, kcError, etcdError].filter(Boolean);
  const error = errors.length > 0 ? errors.map(String).join('; ') : undefined;

  const components: ComponentCryptoStatus[] = [];

  // --- Build API server status ---
  if (apiServer) {
    const profile = (apiServer as APIServerResource).spec?.tlsSecurityProfile;
    const { minVersion, maxVersion } = resolveTlsVersions(profile);
    const ciphers = profile?.custom?.ciphers ?? [];
    const mlKem = detectMlKemInCipherConfig(ciphers);

    components.push({
      name: 'API Server',
      component: 'apiserver',
      resourceRef: {
        kind: 'APIServer',
        name: 'cluster',
        apiVersion: 'config.openshift.io/v1',
      },
      tlsMinVersion: minVersion,
      tlsMaxVersion: maxVersion,
      tlsProfile: (profile?.type as ComponentCryptoStatus['tlsProfile']) ?? undefined,
      cipherSuites: ciphers,
      mlKemAvailable: mlKem.available,
      mlKemEnabled: mlKem.enabled,
      mlDsaAvailable: false, // Phase 2: check serving cert
      mlDsaEnabled: false,
      pqReadiness: mlKem.enabled ? 'partial' : 'not-ready',
      notes: profile?.type
        ? `TLS profile: ${profile.type}`
        : 'Using default profile (Intermediate)',
    });
  }

  // --- Build ingress controller statuses ---
  if (ingressControllers && Array.isArray(ingressControllers)) {
    for (const ic of ingressControllers) {
      const profile = ic.spec?.tlsSecurityProfile;
      const { minVersion, maxVersion } = resolveTlsVersions(profile);
      const ciphers = profile?.custom?.ciphers ?? [];
      const mlKem = detectMlKemInCipherConfig(ciphers);
      const name = ic.metadata?.name ?? 'unknown';

      components.push({
        name: `Ingress: ${name}`,
        component: 'ingress',
        resourceRef: {
          kind: 'IngressController',
          namespace: 'openshift-ingress-operator',
          name,
          apiVersion: 'operator.openshift.io/v1',
        },
        tlsMinVersion: minVersion,
        tlsMaxVersion: maxVersion,
        tlsProfile: (profile?.type as ComponentCryptoStatus['tlsProfile']) ?? undefined,
        cipherSuites: ciphers,
        mlKemAvailable: mlKem.available,
        mlKemEnabled: mlKem.enabled,
        mlDsaAvailable: false,
        mlDsaEnabled: false,
        pqReadiness: mlKem.enabled ? 'partial' : 'not-ready',
        notes: profile?.type
          ? `TLS profile: ${profile.type}`
          : 'Using default profile (Intermediate)',
      });
    }
  }

  // --- Build kubelet config statuses ---
  if (kubeletConfigs && Array.isArray(kubeletConfigs)) {
    for (const kc of kubeletConfigs) {
      const spec = (kc as Record<string, unknown>).spec as
        | { tlsSecurityProfile?: { type?: string; custom?: { ciphers?: string[]; minTLSVersion?: string } } }
        | undefined;
      const profile = spec?.tlsSecurityProfile;
      const { minVersion, maxVersion } = resolveTlsVersions(profile);
      const ciphers = profile?.custom?.ciphers ?? [];
      const mlKem = detectMlKemInCipherConfig(ciphers);
      const name = kc.metadata?.name ?? 'unknown';

      components.push({
        name: `Kubelet: ${name}`,
        component: 'kubelet',
        resourceRef: {
          kind: 'KubeletConfig',
          name,
          apiVersion: 'machineconfiguration.openshift.io/v1',
        },
        tlsMinVersion: minVersion,
        tlsMaxVersion: maxVersion,
        tlsProfile: (profile?.type as ComponentCryptoStatus['tlsProfile']) ?? undefined,
        cipherSuites: ciphers,
        mlKemAvailable: mlKem.available,
        mlKemEnabled: mlKem.enabled,
        mlDsaAvailable: false,
        mlDsaEnabled: false,
        pqReadiness: mlKem.enabled ? 'partial' : 'not-ready',
      });
    }
  }

  // --- Build etcd status ---
  if (etcd) {
    components.push({
      name: 'etcd',
      component: 'etcd',
      resourceRef: {
        kind: 'Etcd',
        name: 'cluster',
        apiVersion: 'operator.openshift.io/v1',
      },
      tlsMinVersion: 'TLS1.2', // etcd in OCP defaults to TLS 1.2 minimum
      tlsMaxVersion: 'TLS1.3',
      cipherSuites: [],
      mlKemAvailable: false,
      mlKemEnabled: false,
      mlDsaAvailable: false,
      mlDsaEnabled: false,
      pqReadiness: 'not-ready',
      notes: 'etcd TLS configuration is managed by the etcd operator',
    });
  }

  return { components, loaded, error };
}
