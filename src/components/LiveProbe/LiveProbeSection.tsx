/**
 * Section: live TLS liveness scan.
 *
 * The config-based tables above answer "what is *configured*"; this
 * section answers "what is *actually served*" — including components
 * that ship their own TLS stacks and may still accept TLS 1.2 on an
 * otherwise TLS 1.3 cluster. An in-cluster prober sidecar performs the
 * handshakes (the browser cannot); see DESIGN.md.
 */

import React from 'react';
import {
  Alert,
  Button,
  Card,
  CardBody,
  CardTitle,
  Flex,
  FlexItem,
  Label,
  Spinner,
} from '@patternfly/react-core';
import { SyncAltIcon } from '@patternfly/react-icons';
import {
  Table,
  Thead,
  Tbody,
  Tr,
  Th,
  Td,
} from '@patternfly/react-table';
import type {
  TlsProbeStatus,
  TlsProbeTarget,
  TlsProbeVerdict,
} from '@/models/types';
import { summarizeProbe, orderProbeResults } from '@/utils/tlsProbe';
import { DataSourceTag } from '../DataSourceTag';

interface LiveProbeSectionProps {
  data: TlsProbeStatus | null;
  scanning: boolean;
  error?: string;
  rescan: () => void;
}

const noteStyle: React.CSSProperties = {
  fontSize: 'var(--pf-t--global--font--size--xs)',
  color: 'var(--pf-t--global--color--200)',
};

/**
 * Why a target read "unreachable" — as perceived from the prober's
 * vantage point in this namespace. 'refused' is a fact about the
 * target (nothing answered on that port); 'filtered' is a fact about
 * the observation boundary (traffic was silently dropped — the usual
 * suspects are NetworkPolicy or a firewall), so the note says so.
 */
function unreachableReasonLabel(
  reason: TlsProbeTarget['unreachableReason'],
): React.ReactNode {
  switch (reason) {
    case 'refused':
      return (
        <>
          <Label color="grey" isCompact>no listener</Label>
          <div style={noteStyle}>
            connection refused — nothing answered on that port from the
            scan&apos;s vantage
          </div>
        </>
      );
    case 'filtered':
      return (
        <>
          <Label color="grey" isCompact>filtered</Label>
          <div style={noteStyle}>
            no answer — likely NetworkPolicy or a firewall; reachability
            is measured from this namespace
          </div>
        </>
      );
    case 'dns':
      return (
        <Label color="grey" isCompact>name not resolved</Label>
      );
    default:
      // Older prober results carry no reason: plain Unreachable stays.
      return null;
  }
}

/**
 * Route termination provenance. What an observation covers depends on
 * where TLS terminates: edge = the router's TLS; passthrough = the
 * workload's own TLS end-to-end (the observation IS the workload's
 * handshake); reencrypt = the router side only — the backend leg is
 * re-encrypted and NOT visible from the route.
 */
function terminationLabel(
  termination: TlsProbeTarget['termination'],
): React.ReactNode {
  switch (termination) {
    case 'edge':
      return <Label color="grey" isCompact>router TLS</Label>;
    case 'passthrough':
      return <Label color="grey" isCompact>end-to-end workload TLS</Label>;
    case 'reencrypt':
      return <Label color="grey" isCompact>router side only</Label>;
    default:
      return null;
  }
}

function verdictLabel(verdict: TlsProbeVerdict): React.ReactNode {
  switch (verdict) {
    case 'pq-ready':
      return <Label color="green">TLS 1.3 + ML-KEM</Label>;
    case 'modern-tls13':
      return <Label color="green">TLS 1.3</Label>;
    case 'legacy-tls12':
      return <Label color="red">Accepts TLS 1.2</Label>;
    case 'tls12-only':
      return <Label color="red">TLS 1.2 only</Label>;
    case 'not-tls':
      return <Label color="grey">Not TLS</Label>;
    default:
      return <Label color="grey">Unreachable</Label>;
  }
}

export const LiveProbeSection: React.FC<LiveProbeSectionProps> = ({
  data,
  scanning,
  error,
  rescan,
}) => {
  const results = data?.results ?? [];
  const summary = summarizeProbe(results);
  const ordered = orderProbeResults(results);
  const finishedAt = data?.finished
    ? new Date(data.finished * 1000).toLocaleString()
    : undefined;

  return (
    <Card>
      <CardTitle>
        <Flex alignItems={{ default: 'alignItemsCenter' }} justifyContent={{ default: 'justifyContentSpaceBetween' }}>
          <FlexItem>Live TLS Liveness Scan</FlexItem>
          <FlexItem>
            <Button
              variant="secondary"
              icon={<SyncAltIcon />}
              onClick={rescan}
              isDisabled={scanning}
            >
              {scanning ? 'Scanning…' : 'Rescan'}
            </Button>
          </FlexItem>
        </Flex>
      </CardTitle>
      <CardBody>
        <p
          style={{
            fontSize: 'var(--pf-t--global--font--size--sm)',
            color: 'var(--pf-t--global--color--200)',
            marginBottom: 'var(--pf-t--global--spacer--md)',
          }}
        >
          Actual handshakes against cluster services and routes, performed
          in-cluster by the prober sidecar — ground truth, independent of
          configuration. Components with their own TLS stacks can still
          accept TLS 1.2 even on a TLS 1.3 cluster.
        </p>

        {error && (
          <Alert variant="danger" title="Scanner error" isInline>
            {error}
          </Alert>
        )}

        {scanning && !results.length && (
          <div style={{ display: 'flex', gap: '8px', alignItems: 'center', margin: '16px 0' }}>
            <Spinner size="md" />
            <span>Scanning {data?.targetCount ?? ''} endpoints…</span>
          </div>
        )}

        {data?.error && (
          <Alert variant="warning" title="Scan incomplete" isInline>
            {String(data.error)}
          </Alert>
        )}

        {data?.routesSkipped && !data?.error && (
          <Alert variant="info" title="Services-only scan" isInline>
            Routes could not be listed (prober lacks route read permission),
            so this scan covers cluster Services only. Counts may understate
            the total.
          </Alert>
        )}

        {results.length > 0 && (
          <>
            {summary.hasLegacy ? (
              <Alert variant="danger" title={`${summary.legacyTls12} endpoint(s) still accept TLS 1.2`} isInline>
                These endpoints negotiate TLS 1.2 today. They ship their own TLS
                stacks — check the operator/component before assuming the
                platform default covers them.
              </Alert>
            ) : (
              <p style={{ marginBottom: '12px' }}>
                No endpoint accepting TLS 1.2 was found.
              </p>
            )}

            <div style={{ marginBottom: '12px', fontSize: 'var(--pf-t--global--font--size--sm)' }}>
              {summary.total} endpoints — {summary.pqReady} PQ (ML-KEM),{' '}
              {summary.modernTls13} TLS 1.3,{' '}
              {summary.legacyTls12} accepting TLS 1.2, {summary.unreachable} unreachable.
              {finishedAt && <> Last scanned {finishedAt}.</>}
              {data?.openssl && <> Prober: {data.openssl}.</>}
            </div>

            <Table aria-label="Live TLS probe results" variant="compact">
              <Thead>
                <Tr>
                  <Th>Endpoint</Th>
                  <Th>Kind</Th>
                  <Th>Verdict</Th>
                  <Th>Group</Th>
                </Tr>
              </Thead>
              <Tbody>
                {ordered.map((t: TlsProbeTarget) => (
                  <Tr key={t.id}>
                    <Td>
                      {t.host}:{t.port}
                      <div
                        style={{
                          fontSize: 'var(--pf-t--global--font--size--xs)',
                          color: 'var(--pf-t--global--color--200)',
                        }}
                      >
                        {t.namespace}/{t.name}
                      </div>
                    </Td>
                    <Td>{t.kind}</Td>
                    <Td>
                      {verdictLabel(t.verdict)}
                      {t.verdict === 'unreachable' && t.unreachableReason && (
                        <div style={{ marginTop: 'var(--pf-t--global--spacer--xs)' }}>
                          {unreachableReasonLabel(t.unreachableReason)}
                        </div>
                      )}
                      {t.termination && (
                        <div style={{ marginTop: 'var(--pf-t--global--spacer--xs)' }}>
                          {terminationLabel(t.termination)}
                        </div>
                      )}
                      {t.termination === 'reencrypt' && (
                        <div
                          style={{
                            fontSize: 'var(--pf-t--global--font--size--xs)',
                            color: 'var(--pf-t--global--color--200)',
                          }}
                        >
                          backends: not visible
                        </div>
                      )}
                    </Td>
                    <Td>{t.negotiatedGroup ?? '—'}</Td>
                  </Tr>
                ))}
              </Tbody>
            </Table>

            {/* ACS boundary: what routes CANNOT show. */}
            <div
              style={{
                marginTop: 'var(--pf-t--global--spacer--md)',
                fontSize: 'var(--pf-t--global--font--size--sm)',
                color: 'var(--pf-t--global--color--200)',
              }}
            >
              <span>
                Re-encrypted backend TLS and workload-level crypto is not
                visible from routes — Advanced Cluster Security (ACS)
                covers that boundary.
              </span>{' '}
              <DataSourceTag kind="future-acs" />
            </div>
          </>
        )}

        {!scanning && !results.length && !error && (
          <p>No scan results yet — click Rescan.</p>
        )}
      </CardBody>
    </Card>
  );
};
