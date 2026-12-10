/**
 * Certificate expiry + algorithm-distribution tests. The `now` parameter
 * keeps every boundary deterministic: 30d/90d thresholds, negative days
 * (expired), urgent-first ordering, and the family grouping the
 * distribution strip renders.
 */

import { describe, expect, it } from 'vitest';
import type { CertificateInfo } from '@/models/types';
import {
  certificatesWithExpiry,
  classifyExpiry,
  signatureAlgorithmDistribution,
} from '../certExpiry';

const DAY = 24 * 60 * 60 * 1000;
const NOW = new Date('2026-12-10T00:00:00.000Z').getTime();

const cert = (over: Partial<CertificateInfo> = {}): CertificateInfo => ({
  secretRef: { namespace: 'ns', name: 's' },
  subject: 'CN=x',
  issuer: 'CN=ca',
  signatureAlgorithm: 'ECDSA',
  signatureAlgorithmOid: '',
  publicKeyAlgorithm: 'ECDSA',
  notBefore: '2020-01-01T00:00:00.000Z',
  notAfter: '2030-01-01T00:00:00.000Z',
  isPqSignature: false,
  isPqKeyAlgorithm: false,
  ...over,
});

const at = (days: number) =>
  new Date(NOW + days * DAY).toISOString();

describe('classifyExpiry boundaries', () => {
  it('negative days => expired', () => expect(classifyExpiry(-1)).toBe('expired'));
  it('day 0 => expiring (inclusive)', () =>
    expect(classifyExpiry(0)).toBe('expiring'));
  it('day 30 => expiring (inclusive)', () =>
    expect(classifyExpiry(30)).toBe('expiring'));
  it('day 31 => soon', () => expect(classifyExpiry(31)).toBe('soon'));
  it('day 90 => soon (inclusive)', () => expect(classifyExpiry(90)).toBe('soon'));
  it('day 91 => ok', () => expect(classifyExpiry(91)).toBe('ok'));
});

describe('certificatesWithExpiry', () => {
  it('annotates with days remaining and state', () => {
    const [r] = certificatesWithExpiry(
      [cert({ notAfter: at(25) })],
      NOW,
    );
    expect(r.daysRemaining).toBe(25);
    expect(r.expiryState).toBe('expiring');
  });

  it('sorts most urgent first: expired < expiring < soon < ok', () => {
    const out = certificatesWithExpiry(
      [
        cert({ secretRef: { namespace: 'ns', name: 'ok' }, notAfter: at(400) }),
        cert({ secretRef: { namespace: 'ns', name: 'expired' }, notAfter: at(-5) }),
        cert({ secretRef: { namespace: 'ns', name: 'soon' }, notAfter: at(60) }),
        cert({ secretRef: { namespace: 'ns', name: 'expiring' }, notAfter: at(10) }),
      ],
      NOW,
    );
    expect(out.map((r) => r.cert.secretRef.name)).toEqual([
      'expired',
      'expiring',
      'soon',
      'ok',
    ]);
  });

  it('within the same state, fewer days sorts first', () => {
    const out = certificatesWithExpiry(
      [
        cert({ secretRef: { namespace: 'ns', name: 'b' }, notAfter: at(20) }),
        cert({ secretRef: { namespace: 'ns', name: 'a' }, notAfter: at(5) }),
      ],
      NOW,
    );
    expect(out.map((r) => r.cert.secretRef.name)).toEqual(['a', 'b']);
  });
});

describe('signatureAlgorithmDistribution', () => {
  it('groups by family and sorts descending, ML-DSA recognized via OID-style names', () => {
    const dist = signatureAlgorithmDistribution([
      cert({ signatureAlgorithm: 'ECDSA' }),
      cert({ signatureAlgorithm: 'RSASSA-PKCS1-v1_5' }),
      cert({ signatureAlgorithm: 'ECDSA' }),
      cert({ signatureAlgorithm: 'ML-DSA-65' }),
    ]);
    expect(dist).toEqual([
      { family: 'ECDSA', count: 2 },
      { family: 'ML-DSA', count: 1 },
      { family: 'RSA', count: 1 },
    ]);
  });

  it('unknown algorithms land in "other"', () => {
    const dist = signatureAlgorithmDistribution([
      cert({ signatureAlgorithm: 'Ed25519' }),
    ]);
    expect(dist).toEqual([{ family: 'other', count: 1 }]);
  });
});
