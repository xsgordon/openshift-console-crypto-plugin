/**
 * Hook: derive per-node crypto policy facts.
 *
 * ML-KEM inference is based on the node OS image (status.nodeInfo.osImage):
 * RHCOS/RHEL >= 9.8/10 ship OpenSSL 3.5, whose DEFAULT crypto policy enables
 * ML-KEM hybrid TLS 1.3 groups (validated live on an OpenShift 5.0.3 /
 * RHCOS 9.8 cluster). The previously-assumed node annotation
 * (machineconfiguration.openshift.io/crypto-policy) does not exist in
 * practice — it is retained only as an optional manual override if an
 * administrator chooses to set it.
 */

import { useK8sWatchResource } from '@openshift-console/dynamic-plugin-sdk';
import { useMemo } from 'react';
import type { K8sResourceCommon } from '@openshift-console/dynamic-plugin-sdk';
import type { NodeCryptoPolicy } from '@/models/types';
import { NodeModel } from '@/models/resources';
import {
  extractNodeRoles,
  inferNodePqCrypto,
  cryptoPolicyEnablesPq,
} from '@/utils/pqDetection';

/**
 * Optional manual override: an admin may annotate nodes with this key to
 * declare the effective crypto policy (e.g. "FUTURE" or "DEFAULT:+PQ-SAFE").
 * Nodes do not set it by default; OS inference is the primary signal.
 */
const CRYPTO_POLICY_ANNOTATION = 'crypto-dashboard.openshift.io/policy';

interface NodeResource extends K8sResourceCommon {
  metadata: K8sResourceCommon['metadata'] & {
    labels?: Record<string, string>;
    annotations?: Record<string, string>;
  };
  status?: {
    nodeInfo?: {
      osImage?: string;
    };
  };
}

export function useCryptoPolicy(): {
  nodePolicies: NodeCryptoPolicy[];
  loaded: boolean;
  error?: string;
} {
  const [nodes, loaded, error] = useK8sWatchResource<NodeResource[]>({
    groupVersionKind: {
      group: undefined, // core API — no group
      version: NodeModel.apiVersion,
      kind: NodeModel.kind,
    },
    isList: true,
  });

  const nodePolicies = useMemo<NodeCryptoPolicy[]>(() => {
    const list: NodeCryptoPolicy[] = [];

    if (nodes && Array.isArray(nodes)) {
      for (const node of nodes) {
        const name = node.metadata?.name ?? 'unknown';
        const osImage = node.status?.nodeInfo?.osImage;
        const inference = inferNodePqCrypto(osImage);

        // Optional admin annotation can override the assumed policy level.
        const override = node.metadata?.annotations?.[CRYPTO_POLICY_ANNOTATION];
        let policyLevel = override ?? 'DEFAULT (assumed)';
        let subPolicy: string | undefined;

        if (override?.includes(':')) {
          const parts = override.split(':');
          policyLevel = parts[0];
          subPolicy = ':' + parts.slice(1).join(':');
        }

        list.push({
          nodeName: name,
          policyLevel,
          subPolicy,
          roles: extractNodeRoles(node.metadata?.labels),
          osImage,
          pqKemStatus: inference.known ? (inference.pqKemAvailable ? 'yes' : 'no') : 'unknown',
          pqKemReason: inference.reason,
          pqEnabled: override
            ? cryptoPolicyEnablesPq(subPolicy ? `${policyLevel}${subPolicy}` : policyLevel)
            : inference.pqKemEnabled,
        });
      }
    }

    return list;
  }, [nodes]);

  return {
    nodePolicies,
    loaded,
    error: error ? String(error) : undefined,
  };
}
