/**
 * Section: Certificate inventory.
 *
 * Lists TLS certificates parsed from cluster secrets with their
 * signature algorithms and PQ status.
 */

import React from 'react';
import {
  Card,
  CardBody,
  CardTitle,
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

interface CertificateInventoryProps {
  certificates: CertificateInfo[];
}

export const CertificateInventory: React.FC<CertificateInventoryProps> = ({
  certificates,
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

  return (
    <Card>
      <CardTitle>Certificate Inventory</CardTitle>
      <CardBody>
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
            {certificates.map((cert, idx) => (
              <Tr key={`${cert.secretRef.namespace}/${cert.secretRef.name}-${idx}`}>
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
                <Td>{new Date(cert.notAfter).toLocaleDateString()}</Td>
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
