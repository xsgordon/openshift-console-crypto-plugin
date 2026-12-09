/**
 * Hook: watch node crypto policies.
 *
 * Reads node labels/annotations and MachineConfig resources to determine
 * the effective system-wide crypto policy on each node.
 */

import { useK8sWatchResource } from '@openshift-console/dynamic-plugin-sdk';
import type { K8sResourceCommon } from '@openshift-console/dynamic-plugin-sdk';
import type { NodeCryptoPolicy } from '@/models/types';
import { NodeModel } from '@/models/resources';
import { cryptoPolicyEnablesPq } from '@/utils/pqDetection';

/** Annotation/label key where the crypto policy may be reported. */
const CRYPTO_POLICY_ANNOTATION = 'machineconfiguration.openshift.io/crypto-policy';

interface NodeResource extends K8sResourceCommon {
  metadata: K8sResourceCommon['metadata'] & {
    labels?: Record<string, string>;
    annotations?: Record<string, string>;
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

  const nodePolicies: NodeCryptoPolicy[] = [];

  if (nodes && Array.isArray(nodes)) {
    for (const node of nodes) {
      const name = node.metadata?.name ?? 'unknown';
      const annotations = node.metadata?.annotations ?? {};
      const labels = node.metadata?.labels ?? {};

      // Try to find the crypto policy from annotations or labels
      const policyRaw =
        annotations[CRYPTO_POLICY_ANNOTATION] ??
        labels[CRYPTO_POLICY_ANNOTATION] ??
        '';

      // Parse policy level and sub-policy
      let policyLevel = policyRaw || 'Unknown';
      let subPolicy: string | undefined;

      if (policyRaw.includes(':')) {
        const parts = policyRaw.split(':');
        policyLevel = parts[0];
        subPolicy = ':' + parts.slice(1).join(':');
      }

      const fullPolicy = subPolicy ? `${policyLevel}${subPolicy}` : policyLevel;

      nodePolicies.push({
        nodeName: name,
        policyLevel,
        subPolicy,
        pqEnabled: cryptoPolicyEnablesPq(fullPolicy),
      });
    }
  }

  return {
    nodePolicies,
    loaded,
    error: error ? String(error) : undefined,
  };
}
