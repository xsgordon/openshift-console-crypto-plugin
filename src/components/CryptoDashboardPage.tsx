/**
 * CryptoDashboardPage — main dashboard page component.
 *
 * This is the entry point registered in console-extensions.json.
 * It aggregates all crypto data and renders the dashboard layout.
 */

import React from 'react';
import {
  Page,
  PageSection,
  Title,
  Grid,
  GridItem,
  Spinner,
  Alert,
  Divider,
} from '@patternfly/react-core';
import { useClusterCryptoConfig } from '@/hooks/useClusterCryptoConfig';
import { useTlsProbe } from '@/hooks/useTlsProbe';
import { TlsStatusCard } from './SummaryCards/TlsStatusCard';
import { MlKemStatusCard } from './SummaryCards/MlKemStatusCard';
import { MlDsaStatusCard } from './SummaryCards/MlDsaStatusCard';
import { ComponentTable } from './ComponentTable/ComponentTable';
import { CryptoPolicySection } from './CryptoPolicy/CryptoPolicySection';
import { CertificateInventory } from './Certificates/CertificateInventory';
import { LiveProbeSection } from './LiveProbe/LiveProbeSection';

import './CryptoDashboardPage.css';

const CryptoDashboardPage: React.FC = () => {
  const state = useClusterCryptoConfig();
  const probe = useTlsProbe();

  if (!state.loaded) {
    return (
      <Page>
        <PageSection>
          <div className="crypto-dashboard__loading">
            <Spinner size="xl" />
            <p>Loading cluster crypto configuration…</p>
          </div>
        </PageSection>
      </Page>
    );
  }

  return (
    <Page>
      <PageSection variant="default">
        <Title headingLevel="h1" size="2xl">
          Cluster Cryptography
        </Title>
        <p className="crypto-dashboard__subtitle">
          Cryptographic posture overview — TLS versions, post-quantum key
          exchange (ML-KEM), and post-quantum signatures (ML-DSA).
        </p>
      </PageSection>

      {state.error && (
        <PageSection>
          <Alert variant="warning" title="Partial data" isInline>
            Some data could not be loaded: {state.error}
          </Alert>
        </PageSection>
      )}

      {/* Summary cards */}
      <PageSection>
        <Grid hasGutter>
          <GridItem md={4}>
            <TlsStatusCard
              status={state.tlsReadiness}
              components={state.components}
            />
          </GridItem>
          <GridItem md={4}>
            <MlKemStatusCard
              status={state.mlKemReadiness}
              components={state.components}
            />
          </GridItem>
          <GridItem md={4}>
            <MlDsaStatusCard
              status={state.mlDsaReadiness}
              certificates={state.certificates}
            />
          </GridItem>
        </Grid>
      </PageSection>

      <Divider />

      {/* Component detail table */}
      <PageSection>
        <Title headingLevel="h2" size="xl">
          Component Configuration
        </Title>
        <ComponentTable components={state.components} />
      </PageSection>

      <Divider />

      {/* Node crypto policy */}
      <PageSection>
        <CryptoPolicySection nodePolicies={state.nodePolicies} />
      </PageSection>

      <Divider />

      {/* Certificate inventory */}
      <PageSection>
        <CertificateInventory certificates={state.certificates} />
      </PageSection>

      <Divider />

      {/* Live TLS liveness scan (prober sidecar) */}
      <PageSection>
        <LiveProbeSection
          data={probe.data}
          scanning={probe.scanning}
          error={probe.error}
          rescan={probe.rescan}
        />
      </PageSection>
    </Page>
  );
};

export default CryptoDashboardPage;
