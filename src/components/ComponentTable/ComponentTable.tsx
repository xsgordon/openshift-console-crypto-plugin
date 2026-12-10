/**
 * Table showing per-component crypto configuration.
 *
 * One row per cluster component (API server, ingress, etcd, kubelet, etc.)
 * with columns for TLS version, key exchange, signature algorithm, PQ
 * readiness, and — since the mockup restructure — provenance: the profile
 * column renders inherited/Custom/platform-default badges, and the
 * "Configured on" column deep-links to the underlying CR's YAML page so
 * an admin can audit the source of each setting.
 */

import React from 'react';
import {
  Table,
  Thead,
  Tbody,
  Tr,
  Th,
  Td,
} from '@patternfly/react-table';
import { Label } from '@patternfly/react-core';
import type {
  ComponentCryptoStatus,
  ReadinessStatus,
} from '@/models/types';

interface ComponentTableProps {
  components: ComponentCryptoStatus[];
}

function readinessBadge(status: ReadinessStatus): React.ReactNode {
  switch (status) {
    case 'ready':
      return <Label color="green">Ready</Label>;
    case 'partial':
      return <Label color="orange">Partial</Label>;
    case 'not-ready':
      return <Label color="red">Not Ready</Label>;
    default:
      return <Label color="grey">Unknown</Label>;
  }
}

function boolBadge(value: boolean, trueLabel = 'Yes', falseLabel = 'No'): React.ReactNode {
  return value ? (
    <Label color="green">{trueLabel}</Label>
  ) : (
    <Label color="grey">{falseLabel}</Label>
  );
}

/** Inherited named profile / Custom / platform-default provenance badge. */
function profileBadge(profile: ComponentCryptoStatus['tlsProfile']): React.ReactNode {
  if (profile === 'Custom') {
    return <Label color="blue">Custom</Label>;
  }
  if (profile) {
    return <Label color="grey">inherited</Label>;
  }
  return (
    <span
      style={{
        color: 'var(--pf-t--global--color--200)',
        fontStyle: 'italic',
      }}
    >
      platform default
    </span>
  );
}

/** Deep-link to the CR YAML page backing this component. */
function configuredOnHref(resourceRef: ComponentCryptoStatus['resourceRef']): string | undefined {
  if (!resourceRef) return undefined;
  switch (resourceRef.kind) {
    case 'APIServer':
      return '/k8s/cluster/apiservers.config.openshift.io/cluster/yaml';
    case 'IngressController':
      return `/k8s/ns/openshift-ingress-operator/ingresscontrollers.operator.openshift.io/${resourceRef.name}/yaml`;
    case 'KubeletConfig':
      return `/k8s/cluster/kubeletconfigs.machineconfiguration.openshift.io/${resourceRef.name}/yaml`;
    case 'Etcd':
      return '/k8s/cluster/etcds.operator.openshift.io/cluster/yaml';
    default:
      return undefined;
  }
}

export const ComponentTable: React.FC<ComponentTableProps> = ({ components }) => {
  const columnNames = {
    name: 'Component',
    tlsMin: 'TLS Min',
    tlsMax: 'TLS Max',
    profile: 'Profile',
    mlKem: 'ML-KEM',
    mlDsa: 'ML-DSA',
    pqReady: 'PQ Status',
    configuredOn: 'Configured on',
  };

  return (
    <Table aria-label="Cluster component crypto configuration" variant="compact">
      <Thead>
        <Tr>
          <Th>{columnNames.name}</Th>
          <Th>{columnNames.tlsMin}</Th>
          <Th>{columnNames.tlsMax}</Th>
          <Th>{columnNames.profile}</Th>
          <Th>{columnNames.configuredOn}</Th>
          <Th>{columnNames.mlKem}</Th>
          <Th>{columnNames.mlDsa}</Th>
          <Th>{columnNames.pqReady}</Th>
        </Tr>
      </Thead>
      <Tbody>
        {components.map((comp) => {
          const href = configuredOnHref(comp.resourceRef);
          return (
            <Tr key={`${comp.component}-${comp.name}`}>
              <Td dataLabel={columnNames.name}>
                <strong>{comp.name}</strong>
                {comp.notes && (
                  <div
                    style={{
                      fontSize: 'var(--pf-t--global--font--size--xs)',
                      color: 'var(--pf-t--global--color--200)',
                    }}
                  >
                    {comp.notes}
                  </div>
                )}
              </Td>
              <Td dataLabel={columnNames.tlsMin}>{comp.tlsMinVersion}</Td>
              <Td dataLabel={columnNames.tlsMax}>{comp.tlsMaxVersion}</Td>
              <Td dataLabel={columnNames.profile}>{profileBadge(comp.tlsProfile)}</Td>
              <Td dataLabel={columnNames.configuredOn}>
                {href ? <a href={href}>view YAML</a> : '—'}
              </Td>
              <Td dataLabel={columnNames.mlKem}>
                {boolBadge(comp.mlKemEnabled, 'Enabled', 'No')}
              </Td>
              <Td dataLabel={columnNames.mlDsa}>
                {boolBadge(comp.mlDsaEnabled, 'Enabled', 'No')}
              </Td>
              <Td dataLabel={columnNames.pqReady}>
                {readinessBadge(comp.pqReadiness)}
              </Td>
            </Tr>
          );
        })}
      </Tbody>
    </Table>
  );
};
