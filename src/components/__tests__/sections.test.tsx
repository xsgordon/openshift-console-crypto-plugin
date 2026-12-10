/**
 * Component render tests — the largest previously-untested surface.
 * These assert the HUMAN-VISIBLE outputs: badge text, banner titles,
 * count sentences, and reasoning notes. Wire-level data is already
 * pinned by the hook tests; what these guard against is the silent
 * render-layer break (renamed prop, badge mapping drift, count computed
 * from the wrong field) that typechecking cannot catch.
 */

import { afterEach, describe, expect, it } from 'vitest';
import { cleanup, render, screen } from '@testing-library/react';
import type {
  CertificateInfo,
  ComponentCryptoStatus,
  NodeCryptoPolicy,
  TlsProbeStatus,
} from '@/models/types';
import { TlsStatusCard } from '../SummaryCards/TlsStatusCard';
import { MlKemStatusCard } from '../SummaryCards/MlKemStatusCard';
import { MlDsaStatusCard } from '../SummaryCards/MlDsaStatusCard';
import { ComponentTable } from '../ComponentTable/ComponentTable';
import { CryptoPolicySection } from '../CryptoPolicy/CryptoPolicySection';
import { CertificateInventory } from '../Certificates/CertificateInventory';
import { LiveProbeSection } from '../LiveProbe/LiveProbeSection';

const component = (over: Partial<ComponentCryptoStatus> = {}): ComponentCryptoStatus => ({
  name: 'x',
  component: 'apiserver',
  tlsMinVersion: 'TLS1.3',
  tlsMaxVersion: 'TLS1.3',
  cipherSuites: [],
  mlKemAvailable: false,
  mlKemEnabled: false,
  mlDsaAvailable: false,
  mlDsaEnabled: false,
  pqReadiness: 'unknown',
  ...over,
});

const certificate = (over: Partial<CertificateInfo> = {}): CertificateInfo => ({
  secretRef: { namespace: 'openshift-config', name: 's' },
  subject: 'CN=fresh',
  issuer: 'CN=ca',
  signatureAlgorithm: 'ECDSA',
  signatureAlgorithmOid: '',
  publicKeyAlgorithm: 'ECDSA',
  notBefore: '2026-01-01T00:00:00.000Z',
  notAfter: '2027-01-01T00:00:00.000Z',
  isPqSignature: false,
  isPqKeyAlgorithm: false,
  ...over,
});

const nodePolicy = (over: Partial<NodeCryptoPolicy> = {}): NodeCryptoPolicy => ({
  nodeName: 'node-1',
  policyLevel: 'DEFAULT (assumed)',
  roles: ['master', 'worker'],
  pqKemStatus: 'yes',
  pqKemReason: 'RHCOS 9.8 ships OpenSSL 3.5+; DEFAULT policy enables ML-KEM hybrid TLS 1.3 groups',
  pqEnabled: true,
  ...over,
});

afterEach(cleanup);

describe('summary cards', () => {
  it('TLS card shows status, count, and readiness sentence', () => {
    render(
      <TlsStatusCard
        status="ready"
        components={[
          component({ name: 'a', tlsMinVersion: 'TLS1.3' }),
          component({ name: 'b', tlsMinVersion: 'TLS1.3' }),
        ]}
      />,
    );
    expect(screen.getByText('2 of 2 on TLS 1.3')).toBeTruthy();
    expect(screen.getByText('All components enforce TLS 1.3 minimum')).toBeTruthy();
  });

  it('ML-KEM card counts enabled components and spells out partial', () => {
    render(
      <MlKemStatusCard
        status="partial"
        components={[
          component({ name: 'a', mlKemEnabled: true }),
          component({ name: 'b', mlKemEnabled: false }),
        ]}
      />,
    );
    expect(screen.getByText('1 of 2 components')).toBeTruthy();
    expect(screen.getByText('Some components have ML-KEM key exchange configured')).toBeTruthy();
  });

  it('ML-DSA card reports zero-classical honestly', () => {
    render(
      <MlDsaStatusCard
        status="not-ready"
        certificates={[certificate(), certificate()]}
      />,
    );
    expect(screen.getByText('0 of 2 certificates')).toBeTruthy();
    expect(screen.getByText('No post-quantum certificate signatures found')).toBeTruthy();
  });
});

describe('component table', () => {
  it('maps readiness states to visible badges and shows notes', () => {
    render(
      <ComponentTable
        components={[
          component({ name: 'API Server', pqReadiness: 'ready', mlKemEnabled: true }),
          component({ name: 'Ingress: default', pqReadiness: 'partial', mlKemEnabled: false, mlKemAvailable: true }),
          component({ name: 'etcd', pqReadiness: 'not-ready' }),
          component({ name: 'weird', pqReadiness: 'unknown' }),
        ]}
      />,
    );
    expect(screen.getAllByText('Ready').length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText('Partial').length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText('Not Ready').length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText('Unknown').length).toBeGreaterThanOrEqual(1);
    // Badge columns: ML-KEM 'Enabled' once (API Server row); 'No' covers
    // the remaining 3 ML-KEM badges plus all 4 ML-DSA badges (7 total).
    expect(screen.getAllByText('Enabled').length).toBe(1);
    expect(screen.getAllByText('No').length).toBe(7);
  });
});

describe('node crypto policy section', () => {
  it('groups nodes and surfaces the OS-inference reason', () => {
    render(<CryptoPolicySection nodePolicies={[nodePolicy()]} />);
    expect(screen.getByText('DEFAULT (assumed)')).toBeTruthy();
    expect(screen.getByText('ML-KEM available')).toBeTruthy();
    expect(
      screen.getByText(/RHCOS 9.8 ships OpenSSL 3.5+/),
    ).toBeTruthy();
  });
});

describe('certificate inventory', () => {
  it('labels PQ vs classical certificates', () => {
    render(
      <CertificateInventory
        certificates={[
          certificate({ isPqSignature: true, signatureAlgorithm: 'ML-DSA-65' }),
          certificate(),
        ]}
      />,
    );
    expect(screen.getByText('ML-DSA-65')).toBeTruthy();
    expect(screen.getByText('ML-DSA')).toBeTruthy();
    expect(screen.getByText('Classical')).toBeTruthy();
  });

  it('explains itself when empty', () => {
    render(<CertificateInventory certificates={[]} />);
    expect(
      screen.getByText(/No TLS certificates found or insufficient permissions/),
    ).toBeTruthy();
  });
});

describe('live TLS liveness scan section', () => {
  const payload = (over: Partial<TlsProbeStatus>): TlsProbeStatus => ({
    status: 'complete',
    targetCount: 3,
    openssl: 'OpenSSL 3.5.9',
    routesSkipped: false,
    pendingRerun: false,
    results: [
      {
        id: 'service/a/ns:443',
        kind: 'Service',
        namespace: 'ns',
        name: 'a',
        host: 'a.ns.svc',
        port: 443,
        verdict: 'legacy-tls12',
        tls12Accepted: true,
        tls13Accepted: true,
        negotiatedGroup: null,
      },
      {
        id: 'route/b',
        kind: 'Route',
        namespace: 'ns',
        name: 'b',
        host: 'b.apps.example.com',
        port: 443,
        verdict: 'pq-ready',
        tls12Accepted: false,
        tls13Accepted: true,
        negotiatedGroup: 'X25519MLKEM768',
      },
      {
        id: 'service/c/ns:443',
        kind: 'Service',
        namespace: 'ns',
        name: 'c',
        host: 'c.ns.svc',
        port: 443,
        verdict: 'modern-tls13',
        tls12Accepted: false,
        tls13Accepted: true,
        negotiatedGroup: null,
      },
    ],
    ...over,
  });

  it('banners legacy endpoints and orders worst-first', () => {
    const { container } = render(
      <LiveProbeSection data={payload({})} scanning={false} rescan={() => {}} />,
    );

    expect(screen.getByText('1 endpoint(s) still accept TLS 1.2')).toBeTruthy();
    expect(screen.getAllByText('Accepts TLS 1.2').length).toBe(1);
    expect(screen.getByText('TLS 1.3 + ML-KEM')).toBeTruthy();
    expect(screen.getByText('X25519MLKEM768')).toBeTruthy();
    expect(container.textContent).toContain('3 endpoints — 1 PQ (ML-KEM), 1 TLS 1.3, 1 accepting TLS 1.2, 0 unreachable.');
    // Rescan affordance visible
    expect(screen.getByRole('button', { name: /Rescan/ })).toBeTruthy();
    // Worst-first ordering: the legacy row must precede the pq-ready row
    const html = container.innerHTML;
    expect(html.indexOf('Accepts TLS 1.2')).toBeLessThan(html.indexOf('TLS 1.3 + ML-KEM'));
  });

  it('shows the services-only notice when route enumeration failed', () => {
    render(
      <LiveProbeSection
        data={payload({ routesSkipped: true })}
        scanning={false}
        rescan={() => {}}
      />,
    );
    expect(screen.getByText('Services-only scan')).toBeTruthy();
  });

  it('surfaces a scanner error instead of silence', () => {
    render(
      <LiveProbeSection
        data={null}
        scanning={false}
        error="TLS scanner unavailable (HTTP 500)"
        rescan={() => {}}
      />,
    );
    expect(screen.getByText('Scanner error')).toBeTruthy();
    expect(screen.getByText(/TLS scanner unavailable/)).toBeTruthy();
  });
});
