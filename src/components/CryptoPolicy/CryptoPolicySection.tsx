/**
 * Section: Node crypto policy distribution.
 *
 * Groups nodes by their system-wide crypto policy level and shows
 * a distribution view.
 */

import React from 'react';
import {
  Card,
  CardBody,
  CardTitle,
  DescriptionList,
  DescriptionListGroup,
  DescriptionListTerm,
  DescriptionListDescription,
  Label,
  Progress,
  ProgressMeasureLocation,
} from '@patternfly/react-core';
import type { NodeCryptoPolicy } from '@/models/types';

interface CryptoPolicySectionProps {
  nodePolicies: NodeCryptoPolicy[];
}

export const CryptoPolicySection: React.FC<CryptoPolicySectionProps> = ({
  nodePolicies,
}) => {
  // Group nodes by full policy string
  const policyGroups = new Map<string, NodeCryptoPolicy[]>();

  for (const np of nodePolicies) {
    const key = np.subPolicy
      ? `${np.policyLevel}${np.subPolicy}`
      : np.policyLevel;
    const group = policyGroups.get(key) ?? [];
    group.push(np);
    policyGroups.set(key, group);
  }

  const totalNodes = nodePolicies.length;

  return (
    <Card>
      <CardTitle>Node Crypto Policy Distribution</CardTitle>
      <CardBody>
        {totalNodes === 0 ? (
          <p>No node crypto policy data available.</p>
        ) : (
          <DescriptionList>
            {Array.from(policyGroups.entries()).map(([policy, nodes]) => (
              <DescriptionListGroup key={policy}>
                <DescriptionListTerm>
                  {policy}{' '}
                  {nodes[0]?.pqKemStatus === 'yes' && (
                    <Label color="green" isCompact>
                      ML-KEM available
                    </Label>
                  )}
                  {nodes[0]?.pqKemStatus === 'unknown' && (
                    <Label color="grey" isCompact>
                      Unknown
                    </Label>
                  )}
                </DescriptionListTerm>
                <DescriptionListDescription>
                  <Progress
                    value={(nodes.length / totalNodes) * 100}
                    title={`${nodes.length} of ${totalNodes} nodes`}
                    measureLocation={ProgressMeasureLocation.outside}
                    label={`${nodes.length} node${nodes.length !== 1 ? 's' : ''}`}
                    aria-label={`${policy}: ${nodes.length} nodes`}
                  />
                  {nodes[0]?.pqKemReason && (
                    <div
                      style={{
                        fontSize: 'var(--pf-t--global--font--size--xs)',
                        color: 'var(--pf-t--global--color--200)',
                      }}
                    >
                      {nodes[0].pqKemReason}
                    </div>
                  )}
                </DescriptionListDescription>
              </DescriptionListGroup>
            ))}
          </DescriptionList>
        )}
      </CardBody>
    </Card>
  );
};
