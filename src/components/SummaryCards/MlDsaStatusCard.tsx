/**
 * Summary card: ML-DSA (post-quantum digital signatures) readiness.
 */

import React from 'react';
import type { ReadinessStatus, CertificateInfo } from '@/models/types';
import { StatusCard } from './StatusCard';

interface MlDsaStatusCardProps {
  status: ReadinessStatus;
  certificates: CertificateInfo[];
}

export const MlDsaStatusCard: React.FC<MlDsaStatusCardProps> = ({
  status,
  certificates,
}) => {
  const pqCount = certificates.filter((c) => c.isPqSignature).length;

  const summary =
    status === 'ready'
      ? 'All certificates use ML-DSA signatures'
      : status === 'partial'
        ? 'Some certificates use ML-DSA signatures'
        : status === 'not-ready'
          ? 'No post-quantum certificate signatures found'
          : 'Unable to determine certificate signature algorithms';

  return (
    <StatusCard
      title="ML-DSA (FIPS 204)"
      status={status}
      count={`${pqCount} of ${certificates.length} certificates`}
      summary={summary}
    />
  );
};
