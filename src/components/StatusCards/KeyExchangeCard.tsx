/**
 * KeyExchangeCard — ML-KEM hybrid key-exchange status.
 *
 * Counts prefer the live liveness scan (observed endpoints, the primary
 * signal); when no scan has run yet the card falls back to config
 * inference and says so — the "configured view" honesty rule.
 */

import React from 'react';
import { Card, CardBody, CardTitle, Flex, FlexItem, Label } from '@patternfly/react-core';
import type { ProbeSummary } from '@/utils/tlsProbe';
import { DataSourceTag } from '../DataSourceTag';

interface KeyExchangeCardProps {
  probeSummary: ProbeSummary | null;
  configEnabledCount: number;
  configTotal: number;
}

export const KeyExchangeCard: React.FC<KeyExchangeCardProps> = ({
  probeSummary,
  configEnabledCount,
  configTotal,
}) => {
  const observed = probeSummary !== null;
  const pqCount = observed ? probeSummary.pqReady : configEnabledCount;
  const total = observed ? probeSummary.total : configTotal;

  return (
    <Card isCompact>
      <CardTitle>
        <Flex alignItems={{ default: 'alignItemsCenter' }} gap={{ default: 'gapSm' }}>
          <FlexItem>Key Exchange</FlexItem>
          <FlexItem>
            <DataSourceTag kind="available-today" />
          </FlexItem>
        </Flex>
      </CardTitle>
      <CardBody>
        <div>
          <Label color={pqCount > 0 ? 'green' : 'red'} isCompact>
            ML-KEM hybrid
          </Label>{' '}
          <span>e.g. X25519MLKEM768</span>
        </div>
        <div style={{ marginTop: 'var(--pf-t--global--spacer--xs)', fontSize: 'var(--pf-t--global--font--size--sm)' }}>
          {observed
            ? `${pqCount} of ${total} observed endpoints negotiate the hybrid group`
            : `configured view: ${pqCount} of ${total} components inferred ML-KEM-capable`}
        </div>
        {!observed && (
          <div
            style={{
              fontSize: 'var(--pf-t--global--font--size--xs)',
              color: 'var(--pf-t--global--color--200)',
            }}
          >
            Live scan counts appear here after the first scan.
          </div>
        )}
      </CardBody>
    </Card>
  );
};
