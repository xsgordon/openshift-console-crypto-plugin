/**
 * Summary card: TLS version readiness across cluster components.
 */

import React from 'react';
import type { ReadinessStatus, ComponentCryptoStatus } from '@/models/types';
import { StatusCard } from './StatusCard';
import { compareTlsVersions } from '@/utils/tlsProfiles';

interface TlsStatusCardProps {
  status: ReadinessStatus;
  components: ComponentCryptoStatus[];
}

export const TlsStatusCard: React.FC<TlsStatusCardProps> = ({
  status,
  components,
}) => {
  const tls13Count = components.filter(
    (c) => compareTlsVersions(c.tlsMinVersion, 'TLS1.3') >= 0,
  ).length;

  const summary =
    status === 'ready'
      ? 'All components enforce TLS 1.3 minimum'
      : status === 'partial'
        ? 'Some components still allow TLS 1.2'
        : status === 'not-ready'
          ? 'Components using outdated TLS versions'
          : 'Unable to determine TLS configuration';

  return (
    <StatusCard
      title="TLS Versions"
      status={status}
      count={`${tls13Count} of ${components.length} on TLS 1.3`}
      summary={summary}
    />
  );
};
