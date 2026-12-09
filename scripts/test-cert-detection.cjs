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

  console.log('=== node OS PQ inference ===');
  const { inferNodePqCrypto, applyMlKemInference, extractNodeRoles } = require('../.test-build/utils/pqDetection.js');

  // Actual osImage string from the OpenShift 5.0.3 validation cluster.
  const rhcos98 = inferNodePqCrypto('Red Hat Enterprise Linux CoreOS 9.8.20261124-0 (Plow)');
  check('RHCOS 9.8 -> ML-KEM available', rhcos98.pqKemAvailable, true);
  check('RHCOS 9.8 -> ML-KEM enabled by default', rhcos98.pqKemEnabled, true);
  check('RHCOS 9.8 -> version parsed', rhcos98.osVersion, '9.8');
  check('RHCOS 9.8 -> os name', rhcos98.osName, 'RHCOS');

  const rhcos94 = inferNodePqCrypto('Red Hat Enterprise Linux CoreOS 9.4.20240903.0 (Cortex)');
  check('RHCOS 9.4 -> ML-KEM not available', rhcos94.pqKemAvailable, false);

  const rhel10 = inferNodePqCrypto('Red Hat Enterprise Linux 10.0 (Coughlan)');
  check('RHEL 10 -> ML-KEM available', rhel10.pqKemAvailable, true);

  const noOs = inferNodePqCrypto(undefined);
  check('missing osImage -> unknown', noOs.known, false);

  const weirdOs = inferNodePqCrypto('Some Other Linux');
  check('unparseable osImage -> unknown', weirdOs.known, false);

  console.log('=== component ML-KEM inference ===');
  const node98 = {
    nodeName: 'sno-1',
    policyLevel: 'DEFAULT (assumed)',
    roles: ['control-plane', 'master', 'worker'],
    osImage: 'Red Hat Enterprise Linux CoreOS 9.8.20261124-0 (Plow)',
    pqKemStatus: 'yes',
    pqKemReason: rhcos98.reason,
    pqEnabled: true,
  };
  const node94 = {
    nodeName: 'legacy-1',
    policyLevel: 'DEFAULT (assumed)',
    roles: ['worker'],
    osImage: 'Red Hat Enterprise Linux CoreOS 9.4.20240903.0 (Cortex)',
    pqKemStatus: 'no',
    pqKemReason: rhcos94.reason,
    pqEnabled: false,
  };

  // Mirrors the validation cluster: apiserver on Modern (min TLS 1.3),
  // ingress on default Intermediate (min TLS 1.2).
  const components = [
    { name: 'API Server', component: 'apiserver', tlsMinVersion: 'TLS1.3', tlsMaxVersion: 'TLS1.3',
      cipherSuites: [], mlKemAvailable: false, mlKemEnabled: false, pqReadiness: 'not-ready', notes: 'TLS profile: Modern' },
    { name: 'Ingress: default', component: 'ingress', tlsMinVersion: 'TLS1.2', tlsMaxVersion: 'TLS1.3',
      cipherSuites: [], mlKemAvailable: false, mlKemEnabled: false, pqReadiness: 'not-ready', notes: 'TLS profile: Intermediate' },
  ];

  const inferred = applyMlKemInference(components, [node98]);
  const apiserver = inferred.find((c) => c.component === 'apiserver');
  const ingress = inferred.find((c) => c.component === 'ingress');
  check('apiserver on Modern + PQ nodes -> enabled', apiserver.mlKemEnabled, true);
  check('apiserver on Modern + PQ nodes -> ready (TLS 1.3 enforced)', apiserver.pqReadiness, 'ready');
  check('ingress on Intermediate + PQ nodes -> enabled', ingress.mlKemEnabled, true);
  check('ingress on Intermediate + PQ nodes -> partial (legacy clients allowed on 1.2)', ingress.pqReadiness, 'partial');

  const inferredLegacy = applyMlKemInference(components, [node94]);
  check('PQ-incapable nodes -> apiserver not enabled', inferredLegacy.find((c) => c.component === 'apiserver').mlKemEnabled, false);
  check('PQ-incapable nodes -> apiserver not-ready', inferredLegacy.find((c) => c.component === 'apiserver').pqReadiness, 'not-ready');

  const inferredEmpty = applyMlKemInference(components, []);
  check('no node data -> unknown readiness', inferredEmpty.find((c) => c.component === 'apiserver').pqReadiness, 'unknown');

  check('role label extraction', extractNodeRoles({
    'node-role.kubernetes.io/control-plane': '',
    'node-role.kubernetes.io/worker': '',
    'kubernetes.io/hostname': 'x',
  }), ['control-plane', 'worker']);

  console.log('=== platform default TLS profile by OCP version ===');
  const { resolveTlsVersions, defaultTlsProfileForOcp, parseOcpMajor } = require('../.test-build/utils/tlsProfiles.js');

  check('OCP 5 default profile = Modern', defaultTlsProfileForOcp(5), 'Modern');
  check('OCP 4 default profile = Intermediate', defaultTlsProfileForOcp(4), 'Intermediate');
  check('unknown version -> Intermediate fallback', defaultTlsProfileForOcp(0), 'Intermediate');
  check('parse major from 5.0.3', parseOcpMajor('5.0.3'), 5);
  check('parse major from 4.19.0', parseOcpMajor('4.19.0'), 4);
  check('parse major from undefined', parseOcpMajor(undefined), 0);
  check('unset profile on OCP5 -> min TLS 1.3', resolveTlsVersions(undefined, 'Modern').minVersion, 'TLS1.3');
  check('unset profile on OCP5 -> max TLS 1.3', resolveTlsVersions(undefined, 'Modern').maxVersion, 'TLS1.3');
  check('unset profile on OCP4 -> min TLS 1.2', resolveTlsVersions(undefined, 'Intermediate').minVersion, 'TLS1.2');
  check('explicit Modern profile -> min TLS 1.3 regardless of default', resolveTlsVersions({ type: 'Modern' }, 'Intermediate').minVersion, 'TLS1.3');
  // The real validation-cluster scenario: unset IngressController profile on 5.0.3
  check('validation cluster: unset ingress profile resolves to TLS 1.3 minimum',
    resolveTlsVersions(undefined, defaultTlsProfileForOcp(parseOcpMajor('5.0.3'))).minVersion, 'TLS1.3');

  console.log('');
  if (failures > 0) {
    console.error(`${failures} check(s) FAILED`);
    process.exit(1);
  }
  console.log('All certificate detection checks passed.');
})();
