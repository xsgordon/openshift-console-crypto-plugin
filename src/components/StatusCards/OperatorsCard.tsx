/**
 * OperatorsCard — operator self-reporting shell.
 *
 * The winning mockup models operators DECLARING their crypto status;
 * that needs an API that does not exist yet. Until then the card is an
 * honest shell: nothing is self-reported, and observed namespaces from
 * the live scan are the only thing we can count without inventing data.
 */

import React from 'react';
import { Card, CardBody, CardTitle, Flex, FlexItem, Label } from '@patternfly/react-core';
import { DataSourceTag } from '../DataSourceTag';

interface OperatorsCardProps {
  /** Distinct namespaces seen in the live scan, or null without a scan. */
  observedNamespaces: number | null;
}

export const OperatorsCard: React.FC<OperatorsCardProps> = ({
  observedNamespaces,
}) => (
  <Card isCompact>
    <CardTitle>
      <Flex alignItems={{ default: 'alignItemsCenter' }} gap={{ default: 'gapSm' }}>
        <FlexItem>Operators</FlexItem>
        <FlexItem>
          <DataSourceTag kind="needs-new-api" />
        </FlexItem>
      </Flex>
    </CardTitle>
    <CardBody>
      <div>
        <Label color="grey" isCompact>Self-reported: none</Label>
      </div>
      <div
        style={{
          marginTop: 'var(--pf-t--global--spacer--xs)',
          fontSize: 'var(--pf-t--global--font--size--sm)',
        }}
      >
        Needs an API for operators to declare crypto posture.
      </div>
      <div
        style={{
          fontSize: 'var(--pf-t--global--font--size--xs)',
          color: 'var(--pf-t--global--color--200)',
        }}
      >
        {observedNamespaces === null
          ? 'Namespaces observed via liveness scan will appear after the first scan.'
          : `${observedNamespaces} namespaces observed via liveness scan; 0 operators self-reported.`}
      </div>
    </CardBody>
  </Card>
);
