/**
 * Summary card: ML-KEM (post-quantum key encapsulation) readiness.
 */

import React from 'react';
import type { ReadinessStatus, ComponentCryptoStatus } from '@/models/types';
import { StatusCard } from './StatusCard';

interface MlKemStatusCardProps {
  status: ReadinessStatus;
  components: ComponentCryptoStatus[];
}

export const MlKemStatusCard: React.FC<MlKemStatusCardProps> = ({
  status,
  components,
}) => {
  const enabledCount = components.filter((c) => c.mlKemEnabled).length;

  const summary =
    status === 'ready'
      ? 'All components use ML-KEM hybrid key exchange'
      : status === 'partial'
        ? 'Some components have ML-KEM key exchange configured'
        : status === 'not-ready'
          ? 'No post-quantum key exchange configured'
          : 'Unable to determine ML-KEM configuration';

  return (
    <StatusCard
      title="ML-KEM (FIPS 203)"
      status={status}
      count={`${enabledCount} of ${components.length} components`}
      summary={summary}
    />
  );
};
