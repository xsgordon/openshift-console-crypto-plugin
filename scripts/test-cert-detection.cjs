/**
 * Empirical certificate-detection test for the crypto dashboard plugin.
 *
 * Runs the real src/utils/certParser.ts pipeline (compiled to .test-build)
 * against fixture certificates in tests/fixtures/ — including a real
 * ML-DSA-65 certificate generated with OpenSSL 3.5 — and asserts the
 * post-quantum detection results.
 *
 * Run via: npm run test:detection
 * (which first compiles the utils with tsc using tsconfig.test.json)
 *
 * Fixture provenance (all throwaway test certificates, no real material):
 *   mldsa65.crt  — openssl req -x509 -newkey ml-dsa-65   (post-quantum)
 *   ecdsa.crt    — openssl req -x509 -newkey ec  (P-256)
 *   rsa.crt      — openssl req -x509 -newkey rsa:2048
 *   chain.crt    — concatenation of ecdsa.crt + rsa.crt (multi-cert bundle)
 */

const fs = require('fs');
const path = require('path');
const { parseCertificateBundle } = require('../.test-build/utils/certParser.js');

const FIXTURES_DIR = path.join(__dirname, '..', 'tests', 'fixtures');

let failures = 0;

function check(label, actual, expected) {
  const pass = JSON.stringify(actual) === JSON.stringify(expected);
  if (!pass) failures++;
  console.log(
    `  ${pass ? 'PASS' : 'FAIL'}  ${label}` +
      (pass ? '' : `\n         expected: ${JSON.stringify(expected)}\n         actual:   ${JSON.stringify(actual)}`),
  );
}

async function loadFixture(name) {
  const pem = fs.readFileSync(path.join(FIXTURES_DIR, name));
  return parseCertificateBundle(pem.toString('base64'), {
    namespace: 'test-fixtures',
    name,
  });
}

(async () => {
  console.log('=== ML-DSA-65 certificate ===');
  const mldsa = await loadFixture('mldsa65.crt');
  check('parses 1 cert', mldsa.length, 1);
  check('signature named ML-DSA-65', mldsa[0]?.signatureAlgorithm, 'ML-DSA-65');
  check('public key named ML-DSA-65', mldsa[0]?.publicKeyAlgorithm, 'ML-DSA-65');
  check('detected as PQ signature', mldsa[0]?.isPqSignature, true);

  console.log('=== ECDSA certificate ===');
  const ecdsa = await loadFixture('ecdsa.crt');
  check('parses 1 cert', ecdsa.length, 1);
  check('signature named ECDSA', ecdsa[0]?.signatureAlgorithm, 'ECDSA');
  check('key size 256', ecdsa[0]?.keySize, 256);
  check('not PQ', ecdsa[0]?.isPqSignature, false);

  console.log('=== RSA certificate ===');
  const rsa = await loadFixture('rsa.crt');
  check('parses 1 cert', rsa.length, 1);
  check('key size 2048', rsa[0]?.keySize, 2048);
  check('not PQ', rsa[0]?.isPqSignature, false);

  console.log('=== multi-cert chain bundle ===');
  const chain = await loadFixture('chain.crt');
  check('parses 2 certs', chain.length, 2);
  check('no PQ in classical chain', chain.every((c) => !c.isPqSignature), true);

  console.log('=== malformed input safety ===');
  const junk = await parseCertificateBundle('!!!not-base64!!!', {
    namespace: 'x',
    name: 'junk',
  });
  check('invalid base64 returns []', junk.length, 0);
  const notPem = await parseCertificateBundle(
    Buffer.from('hello world, no certs here').toString('base64'),
    { namespace: 'x', name: 'notpem' },
  );
  check('non-PEM payload returns []', notPem.length, 0);

  console.log('');
  if (failures > 0) {
    console.error(`${failures} check(s) FAILED`);
    process.exit(1);
  }
  console.log('All certificate detection checks passed.');
})();
