/**
 * FipsCard — FIPS interplay with hybrid key exchange.
 *
 * The prototype has no FIPS detection signal yet; the card is honest
 * about that ("Not detected" — not "cluster is not in FIPS") and
 * explains the interplay it WILL surface once detection exists: under
 * FIPS, hybrid groups use NIST curves instead of X25519MLKEM768.
 * Ties to RFE-10248 (FIPS-compliant hybrid KEM groups).
 */

import React from 'react';
import { Card, CardBody, CardTitle, Flex, FlexItem, Label } from '@patternfly/react-core';
import { DataSourceTag } from '../DataSourceTag';

export const FipsCard: React.FC = () => (
  <Card isCompact>
    <CardTitle>
      <Flex alignItems={{ default: 'alignItemsCenter' }} gap={{ default: 'gapSm' }}>
        <FlexItem>FIPS</FlexItem>
        <FlexItem>
          <DataSourceTag kind="needs-new-api" />
        </FlexItem>
      </Flex>
    </CardTitle>
    <CardBody>
      <div>
        <Label color="grey" isCompact>FIPS mode: not detected</Label>
      </div>
      <div
        style={{
          marginTop: 'var(--pf-t--global--spacer--xs)',
          fontSize: 'var(--pf-t--global--font--size--sm)',
        }}
      >
        In FIPS mode, hybrid groups use NIST curves
        (SecP256r1MLKEM768 / SecP384r1MLKEM1024) instead of
        X25519MLKEM768.
      </div>
      <div
        style={{
          fontSize: 'var(--pf-t--global--font--size--xs)',
          color: 'var(--pf-t--global--color--200)',
        }}
      >
        FIPS detection: coming (needs node policy signal).
      </div>
    </CardBody>
  </Card>
);
