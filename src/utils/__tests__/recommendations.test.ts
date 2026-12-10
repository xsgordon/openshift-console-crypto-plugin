/**
 * Recommendation-derivation tests: findings become action items with
 * honest remediation, and each rule only fires on data that actually
 * supports it (no probe data -> no TLS-1.2 recommendation, etc.).
 */

import { describe, expect, it } from 'vitest';
import type { CertificateInfo, CryptoDashboardState, NodeCryptoPolicy } from '@/models/types';
import type { ProbeSummary } from '../tlsProbe';
import { deriveRecommendations } from '../recommendations';

const NOW = new Date('2026-12-10T00:00:00.000Z').getTime();
const DAY = 24 * 60 * 60 * 1000;
const at = (days: number) => new Date(NOW + days * DAY).toISOString();

const cert = (over: Partial<CertificateInfo> = {}): CertificateInfo => ({
  secretRef: { namespace: 'ns', name: 's' },
  subject: 'CN=x',
  issuer: 'CN=ca',
  signatureAlgorithm: 'ECDSA',
  signatureAlgorithmOid: '',
  publicKeyAlgorithm: 'ECDSA',
  notBefore: at(-100),
  notAfter: at(400),
  isPqSignature: false,
  isPqKeyAlgorithm: false,
  ...over,
});

const node = (over: Partial<NodeCryptoPolicy> = {}): NodeCryptoPolicy => ({
  nodeName: 'n1',
  policyLevel: 'DEFAULT (assumed)',
  roles: [],
  pqKemStatus: 'yes',
  pqKemReason: 'RHCOS 9.8',
  pqEnabled: true,
  ...over,
});

const state = (over: Partial<CryptoDashboardState> = {}): CryptoDashboardState => ({
  components: [],
  certificates: [],
  nodePolicies: [],
  tlsReadiness: 'ready',
  mlKemReadiness: 'ready',
  mlDsaReadiness: 'not-ready',
  loaded: true,
  ...over,
});

const probe = (legacy: number): ProbeSummary => ({
  total: 100,
  pqReady: 88,
  modernTls13: 0,
  legacyTls12: legacy,
  unreachable: 0,
  hasLegacy: legacy > 0,
});

describe('deriveRecommendations', () => {
  it('TLS-1.2 endpoints -> warning with count and remediation (adherence + edit link phrase)', () => {
    const recs = deriveRecommendations(state(), probe(12), NOW);
    const tls = recs.find((r) => r.title.includes('still accept TLS 1.2'));
    expect(tls).toBeDefined();
    expect(tls?.severity).toBe('warning');
    expect(tls?.title).toBe('12 endpoint(s) still accept TLS 1.2');
    expect(tls?.body).toContain('spec.tlsAdherence: StrictAllComponents');
    expect(tls?.body).toContain('Edit TLS profile');
  });

  it('no probe data -> no TLS-1.2 recommendation', () => {
    const recs = deriveRecommendations(state(), null, NOW);
    expect(recs.find((r) => r.title.includes('TLS 1.2'))).toBeUndefined();
  });

  it('expired + far-future certs -> warning counts only the <=30d (incl. expired)', () => {
    const recs = deriveRecommendations(
      state({ certificates: [cert({ notAfter: at(-2) }), cert({ notAfter: at(400) })] }),
      null,
      NOW,
    );
    const exp = recs.find((r) => r.title.includes('expiring within 30 days'));
    expect(exp?.title).toBe('1 certificate(s) expired or expiring within 30 days');
    expect(exp?.severity).toBe('warning');
  });

  it('classical certs -> info ML-DSA migration item with data-derived counts', () => {
    const recs = deriveRecommendations(
      state({
        certificates: [
          cert(),
          cert({ isPqSignature: true, signatureAlgorithm: 'ML-DSA-65' }),
        ],
      }),
      null,
      NOW,
    );
    const mig = recs.find((r) => r.title.includes('ML-DSA migration'));
    expect(mig?.title).toBe(
      'ML-DSA migration: 1 of 2 certificates use post-quantum signatures',
    );
    expect(mig?.body).toContain('OCPSTRAT-3881');
  });

  it('all PQ certs -> acknowledging info instead of migration-gap item', () => {
    const recs = deriveRecommendations(
      state({
        certificates: [
          cert({ isPqSignature: true, signatureAlgorithm: 'ML-DSA-65' }),
        ],
      }),
      null,
      NOW,
    );
    expect(recs.find((r) => r.title.includes('ML-DSA migration:'))).toBeUndefined();
    expect(recs.find((r) => r.title.includes('All 1 certificates'))).toBeDefined();
  });

  it('nodes below OpenSSL 3.5 -> upgrade warning', () => {
    const recs = deriveRecommendations(
      state({
        nodePolicies: [
          node(),
          node({ nodeName: 'n2', pqKemStatus: 'no', pqKemReason: 'too old' }),
        ],
      }),
      null,
      NOW,
    );
    const nodes = recs.find((r) => r.title.includes('below OpenSSL 3.5'));
    expect(nodes?.title).toBe('Upgrade 1 node(s) below OpenSSL 3.5');
    expect(nodes?.severity).toBe('warning');
  });

  it('healthy empty cluster with no scan -> no recommendations', () => {
    expect(deriveRecommendations(state(), null, NOW)).toEqual([]);
  });
});
