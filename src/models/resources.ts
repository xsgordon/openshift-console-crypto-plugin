/**
 * Kubernetes / OpenShift resource model references for the console SDK.
 *
 * These objects are passed to useK8sWatchResource() to tell the console
 * which resources to watch.
 */

import type { K8sResourceCommon } from '@openshift-console/dynamic-plugin-sdk';

// ---------------------------------------------------------------------------
// Group / Version / Kind constants
// ---------------------------------------------------------------------------

export const APIServerModel = {
  apiGroup: 'config.openshift.io',
  apiVersion: 'v1',
  kind: 'APIServer',
  abbr: 'AS',
  plural: 'apiservers',
  label: 'APIServer',
  labelPlural: 'APIServers',
};

export const IngressControllerModel = {
  apiGroup: 'operator.openshift.io',
  apiVersion: 'v1',
  kind: 'IngressController',
  abbr: 'IC',
  plural: 'ingresscontrollers',
  label: 'IngressController',
  labelPlural: 'IngressControllers',
  namespaced: true,
};

export const KubeletConfigModel = {
  apiGroup: 'machineconfiguration.openshift.io',
  apiVersion: 'v1',
  kind: 'KubeletConfig',
  abbr: 'KC',
  plural: 'kubeletconfigs',
  label: 'KubeletConfig',
  labelPlural: 'KubeletConfigs',
};

export const EtcdModel = {
  apiGroup: 'operator.openshift.io',
  apiVersion: 'v1',
  kind: 'Etcd',
  abbr: 'ETCD',
  plural: 'etcds',
  label: 'Etcd',
  labelPlural: 'Etcds',
};

export const NodeModel = {
  apiGroup: '',
  apiVersion: 'v1',
  kind: 'Node',
  abbr: 'N',
  plural: 'nodes',
  label: 'Node',
  labelPlural: 'Nodes',
};

export const SecretModel = {
  apiGroup: '',
  apiVersion: 'v1',
  kind: 'Secret',
  abbr: 'S',
  plural: 'secrets',
  label: 'Secret',
  labelPlural: 'Secrets',
  namespaced: true,
};

export const RouteModel = {
  apiGroup: 'route.openshift.io',
  apiVersion: 'v1',
  kind: 'Route',
  abbr: 'RT',
  plural: 'routes',
  label: 'Route',
  labelPlural: 'Routes',
  namespaced: true,
};

export const MachineConfigModel = {
  apiGroup: 'machineconfiguration.openshift.io',
  apiVersion: 'v1',
  kind: 'MachineConfig',
  abbr: 'MC',
  plural: 'machineconfigs',
  label: 'MachineConfig',
  labelPlural: 'MachineConfigs',
};

// ---------------------------------------------------------------------------
// Typed resource interfaces (extend K8sResourceCommon)
// ---------------------------------------------------------------------------

export interface APIServerResource extends K8sResourceCommon {
  spec?: {
    tlsSecurityProfile?: {
      type?: string;
      modern?: Record<string, never>;
      intermediate?: Record<string, never>;
      old?: Record<string, never>;
      custom?: {
        ciphers?: string[];
        minTLSVersion?: string;
      };
    };
  };
}

export interface IngressControllerResource extends K8sResourceCommon {
  spec?: {
    tlsSecurityProfile?: {
      type?: string;
      custom?: {
        ciphers?: string[];
        minTLSVersion?: string;
      };
    };
  };
}

export interface EtcdResource extends K8sResourceCommon {
  spec?: {
    // etcd operator doesn't expose a TLS profile directly in all versions,
    // but observedConfig may reveal cipher preferences.
  };
  status?: {
    conditions?: Array<{
      type: string;
      status: string;
      message?: string;
    }>;
  };
}
