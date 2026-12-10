/**
 * SignatureCard — certificate authentication split: classical vs ML-DSA.
 *
 * Counts are derived from the certificate inventory parsed from TLS
 * secrets (public chains only) — the "Derivable" tier: computed from
 * data the dashboard already holds, no new API needed.
 */

import React from 'react';
import { Card, CardBody, CardTitle, Flex, FlexItem, Label } from '@patternfly/react-core';
import type { CertificateInfo } from '@/models/types';
import { DataSourceTag } from '../DataSourceTag';

interface SignatureCardProps {
  certificates: CertificateInfo[];
}

export const SignatureCard: React.FC<SignatureCardProps> = ({
  certificates,
}) => {
  const pq = certificates.filter((c) => c.isPqSignature).length;
  const classical = certificates.length - pq;

  return (
    <Card isCompact>
      <CardTitle>
        <Flex alignItems={{ default: 'alignItemsCenter' }} gap={{ default: 'gapSm' }}>
          <FlexItem>Certificate Signatures</FlexItem>
          <FlexItem>
            <DataSourceTag kind="derivable" />
          </FlexItem>
        </Flex>
      </CardTitle>
      <CardBody>
        <div>
          <Label color="grey" isCompact>Classical: {classical}</Label>{' '}
          <Label color={pq > 0 ? 'green' : 'grey'} isCompact>ML-DSA: {pq}</Label>
        </div>
        <div
          style={{
            marginTop: 'var(--pf-t--global--spacer--xs)',
            fontSize: 'var(--pf-t--global--font--size--sm)',
          }}
        >
          {certificates.length === 0
            ? 'No certificates in inventory.'
            : pq === certificates.length
              ? 'All certificates use post-quantum signatures.'
              : `${pq} of ${certificates.length} quantum-safe; authentication is the migration gap.`}
        </div>
      </CardBody>
    </Card>
  );
};
