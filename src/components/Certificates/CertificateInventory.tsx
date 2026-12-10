/**
 * Section: Certificate inventory.
 *
 * Mockup restructure: above the table sits a "By algorithm"
 * distribution strip (ML-DSA family highlighted — the migration page the
 * mockup called "certs by algorithm"), and expiry handling sorts the
 * urgent first: expired/expiring ≤30d flagged red, ≤90d orange
 * (deterministic in the pure helper; `now` is injected at render time).
 */

import React from 'react';
import {
  Card,
  CardBody,
  CardTitle,
  Flex,
  FlexItem,
  Label,
} from '@patternfly/react-core';
import {
  Table,
  Thead,
  Tbody,
  Tr,
  Th,
  Td,
} from '@patternfly/react-table';
import type { CertificateInfo } from '@/models/types';
import {
  certificatesWithExpiry,
  signatureAlgorithmDistribution,
  CertExpiryState,
} from '@/utils/certExpiry';
import { DataSourceTag, type DataSourceKind } from '../DataSourceTag';

interface CertificateInventoryProps {
  certificates: CertificateInfo[];
  /** Data-provenance tag rendered in the card title when provided. */
  sourceTag?: DataSourceKind;
}

function expiryBadge(state: CertExpiryState): React.ReactNode {
  switch (state) {
    case 'expired':
      return (
        <Label color="red" isCompact>
          expired
        </Label>
      );
    case 'expiring':
      return (
        <Label color="red" isCompact>
          expiring
        </Label>
      );
    case 'soon':
      return (
        <Label color="orange" isCompact>
          soon
        </Label>
      );
    default:
      return null;
  }
}

export const CertificateInventory: React.FC<CertificateInventoryProps> = ({
  certificates,
  sourceTag,
}) => {
  if (certificates.length === 0) {
    return (
      <Card>
        <CardTitle>Certificate Inventory</CardTitle>
        <CardBody>
          <p>No TLS certificates found or insufficient permissions to read secrets.</p>
        </CardBody>
      </Card>
    );
  }

  const now = Date.now();
  const annotated = certificatesWithExpiry(certificates, now);
  const distribution = signatureAlgorithmDistribution(certificates);

  return (
    <Card>
      <CardTitle>
        <Flex alignItems={{ default: 'alignItemsCenter' }} gap={{ default: 'gapSm' }}>
          <FlexItem>Certificate Inventory</FlexItem>
          {sourceTag && (
            <FlexItem>
              <DataSourceTag kind={sourceTag} />
            </FlexItem>
          )}
        </Flex>
      </CardTitle>
      <CardBody>
        {/* By-algorithm distribution — the migration at a glance. */}
        <Flex gap={{ default: 'gapSm' }} style={{ marginBottom: 'var(--pf-t--global--spacer--md)' }}>
          <FlexItem>
            <span style={{ fontSize: 'var(--pf-t--global--font--size--sm)' }}>
              By algorithm:
            </span>
          </FlexItem>
          {distribution.map(({ family, count }) => (
            <FlexItem key={family}>
              <Label
                color={family === 'ML-DSA' ? 'green' : 'grey'}
                isCompact
              >
                {family}: {count}
              </Label>
            </FlexItem>
          ))}
        </Flex>

        <Table aria-label="TLS certificate inventory" variant="compact">
          <Thead>
            <Tr>
              <Th>Secret</Th>
              <Th>Subject</Th>
              <Th>Issuer</Th>
              <Th>Signature Algorithm</Th>
              <Th>Key Type</Th>
              <Th>Expires</Th>
              <Th>PQ Signature</Th>
            </Tr>
          </Thead>
          <Tbody>
            {annotated.map(({ cert, daysRemaining, expiryState }, idx) => (
              <Tr
                key={`${cert.secretRef.namespace}/${cert.secretRef.name}-${idx}`}
              >
                <Td>
                  {cert.secretRef.namespace}/{cert.secretRef.name}
                </Td>
                <Td>{cert.subject}</Td>
                <Td>{cert.issuer}</Td>
                <Td>
                  {cert.signatureAlgorithm}
                  {cert.isPqSignature && (
                    <>
                      {' '}
                      <Label color="green" isCompact>
                        PQ
                      </Label>
                    </>
                  )}
                </Td>
                <Td>
                  {cert.publicKeyAlgorithm}
                  {cert.keySize ? ` (${cert.keySize})` : ''}
                </Td>
                <Td>
                  {new Date(cert.notAfter).toLocaleDateString()}{' '}
                  {expiryBadge(expiryState)}
                  {expiryState !== 'ok' && (
                    <div
                      style={{
                        fontSize: 'var(--pf-t--global--font--size--xs)',
                        color: 'var(--pf-t--global--color--200)',
                      }}
                    >
                      {daysRemaining < 0
                        ? `${Math.abs(daysRemaining)}d overdue`
                        : `${daysRemaining}d left`}
                    </div>
                  )}
                </Td>
                <Td>
                  {cert.isPqSignature ? (
                    <Label color="green">ML-DSA</Label>
                  ) : (
                    <Label color="grey">Classical</Label>
                  )}
                </Td>
              </Tr>
            ))}
          </Tbody>
        </Table>
      </CardBody>
    </Card>
  );
};
