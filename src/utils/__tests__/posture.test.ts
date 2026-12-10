/**
 * Posture rollup derivation tests — the "Partially quantum-safe"
 * banner logic: observed counts beat config inference, honest sentences,
 * no false certainty when nothing is measured.
 */

import { describe, expect, it } from 'vitest';
import { derivePosture } from '../posture';

const FULL_PROBE = { pqCount: 91, total: 105 };

describe('derivePosture', () => {
  it('key exchange PQ + classical certs -> "Partially quantum-safe" (info)', () => {
    const p = derivePosture({
      probe: FULL_PROBE,
      config: { enabledCount: 3, total: 3 },
      certs: { pqCount: 0, total: 30 },
    });
    expect(p.title).toBe('Partially quantum-safe');
    expect(p.variant).toBe('info');
    expect(p.configuredView).toBe(false);
    expect(p.keyExchangeSentence).toBe(
      'Key exchange (data in transit): ML-KEM hybrid in use on 91 of 105 observed endpoints.',
    );
    expect(p.signatureSentence).toBe(
      'Certificates (authentication): 0 of 30 use ML-DSA signatures; the rest are classical.',
    );
  });

  it('both safe -> "Fully quantum-safe" (success)', () => {
    const p = derivePosture({
      probe: { pqCount: 12, total: 12 },
      config: { enabledCount: 3, total: 3 },
      certs: { pqCount: 5, total: 5 },
    });
    expect(p.title).toBe('Fully quantum-safe');
    expect(p.variant).toBe('success');
  });

  it('no key exchange PQ with data -> "Not quantum-safe" (warning)', () => {
    const p = derivePosture({
      probe: { pqCount: 0, total: 40 },
      config: { enabledCount: 0, total: 3 },
      certs: { pqCount: 0, total: 10 },
    });
    expect(p.title).toBe('Not quantum-safe');
    expect(p.variant).toBe('warning');
    expect(p.keyExchangeSentence).toContain('not in use (0 of 40 observed endpoints)');
  });

  it('no probe data -> configured view fallback with explicit prefix', () => {
    const p = derivePosture({
      probe: null,
      config: { enabledCount: 2, total: 3 },
      certs: { pqCount: 0, total: 9 },
    });
    expect(p.configuredView).toBe(true);
    expect(p.keyExchangeSentence).toBe(
      'configured view: Key exchange (data in transit): ML-KEM hybrid in use on 2 of 3 configured components.',
    );
    // Probe counts must NOT leak into the configured view
    expect(p.keyExchangeSentence).not.toContain('observed endpoints');
  });

  it('nothing measured -> "Quantum readiness unknown" (info)', () => {
    const p = derivePosture({
      probe: null,
      config: { enabledCount: 0, total: 0 },
      certs: { pqCount: 0, total: 0 },
    });
    expect(p.title).toBe('Quantum readiness unknown');
    expect(p.signatureSentence).toBe(
      'Certificates (authentication): none in inventory.',
    );
  });

  it('observed data overrides config inference for the KEX counts', () => {
    const p = derivePosture({
      probe: { pqCount: 1, total: 10 },
      config: { enabledCount: 3, total: 3 },
      certs: { pqCount: 0, total: 0 },
    });
    expect(p.keyExchangeSentence).toContain('1 of 10 observed endpoints');
    expect(p.keyExchangeSentence).not.toContain('3 of 3');
  });
});
