/**
 * Detection test suite for the crypto dashboard plugin.
 *
 * Runs the REAL src/utils pipeline (compiled to .test-build) against
 * fixture data and asserts the post-quantum detection results, the TLS
 * profile resolution matrix, and integration scenarios mirroring the
 * live-verified state of the OpenShift 5.0.3 validation cluster.
 *
 * Run via: npm run test:detection
 * (which first compiles the utils with tsc using tsconfig.test.json)
 *
 * Fixture provenance (all throwaway test certificates, no real material):
 *   mldsa65.crt  — openssl req -x509 -newkey ml-dsa-65   (post-quantum)
 *   ecdsa.crt    — openssl req -x509 -newkey ec  (P-256)
 *   p384.crt     — openssl req -x509 -newkey ec  (P-384)
 *   rsa.crt      — openssl req -x509 -newkey rsa:2048
 *   chain.crt    — concatenation of ecdsa.crt + rsa.crt (multi-cert bundle)
 *
 * Not covered by this harness (would need browser/cluster infrastructure):
 * the React hooks themselves (useK8sWatchResource wiring, rendering), and
 * live TLS probing — the integration tests below encode the OUTCOMES that
 * were verified live against the validation cluster.
 */

const fs = require('fs');
const path = require('path');
const { parseCertificateBundle } = require('../.test-build/utils/certParser.js');

const FIXTURES_DIR = path.join(__dirname, '..', 'tests', 'fixtures');

let failures = 0;
let passed = 0;

function check(label, actual, expected) {
  const pass = JSON.stringify(actual) === JSON.stringify(expected);
  if (!pass) failures++;
  else passed++;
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

  console.log('=== certificate parsing: curve sizes and bundle cap ===');
  // P-384 exercises the namedCurve -> key size mapping.
  const p384 = await loadFixture('p384.crt');
  check('ECDSA P-384 -> key size 384', p384[0]?.keySize, 384);
  check('P-384 -> not PQ', p384[0]?.isPqSignature, false);

  // A bundle of 25 certificates must be capped at MAX_PEM_BLOCKS (20)
  // — the DoS guard added in the security review.
  {
    const oneCert = fs.readFileSync(path.join(FIXTURES_DIR, 'ecdsa.crt'), 'utf8');
    const bigBundle = Buffer.from(oneCert.repeat(25)).toString('base64');
    const capped = await parseCertificateBundle(bigBundle, {
      namespace: 'x',
      name: 'huge-bundle',
    });
    check('25-cert bundle capped at 20', capped.length, 20);
  }

  console.log('=== certificate parsing: mixed PQ/classical migration bundle ===');
  // The operational reality of an ML-DSA migration in progress: some
  // chain members post-quantum, some classical — in ONE secret bundle.
  {
    const mixed = await loadFixture('mixed-pq-classical.crt');
    check('mixed bundle parses all 3 certs', mixed.length, 3);

    // Order is preserved: the parser processes blocks sequentially, so
    // the first result is the ML-DSA member of the bundle.
    check('mixed bundle: first cert is the ML-DSA one', mixed[0]?.subject, 'CN=mldsa-test');
    check('mixed bundle: first cert classified PQ', mixed[0]?.isPqSignature, true);
    check('mixed bundle: first cert named ML-DSA-65', mixed[0]?.signatureAlgorithm, 'ML-DSA-65');

    // The classical members are honestly labeled.
    check('mixed bundle: second cert not PQ', mixed[1]?.isPqSignature, false);
    check('mixed bundle: third cert not PQ', mixed[2]?.isPqSignature, false);

    // An aggregate over such a bundle reports 'partial' — the exact
    // state a cluster mid-migration is in.
    const { aggregateReadiness } = require('../.test-build/utils/pqDetection.js');
    check(
      'mixed bundle aggregates to partial (migration in progress)',
      aggregateReadiness(mixed.map((c) => c.isPqSignature)),
      'partial',
    );
  }

  console.log('=== certificate parsing: P-521 and expiry fidelity ===');
  {
    const p521 = await loadFixture('p521.crt');
    check('ECDSA P-521 -> key size 521', p521[0]?.keySize, 521);
    check('P-521 -> not PQ', p521[0]?.isPqSignature, false);

    // The parser carries notBefore/notAfter faithfully; the DASHBOARD not
    // yet surfaces expiry (observed product gap) — this pins the parsed
    // dates so future expiry-display wiring has ground truth to rely on.
    const expired = await loadFixture('expired.crt');
    check('expired cert: subject parses', expired[0]?.subject, 'CN=expired-test');
    check('expired cert: notBefore preserved', expired[0]?.notBefore, '2020-01-01T00:00:00.000Z');
    const notAfter = new Date(expired[0]?.notAfter ?? '');
    check('expired cert: notAfter is a valid date', !isNaN(notAfter.getTime()), true);
    check('expired cert: notAfter is in the past', Date.now() > notAfter.getTime(), true);
    check('expired cert: not PQ', expired[0]?.isPqSignature, false);
  }

  console.log('=== certificate parsing: malformed block mid-bundle ===');
  // A garbage PEM block between two valid certificates — robustness case
  // from the security review (per-block try/catch). The garbage must be
  // skipped without a throw and without losing the valid neighbours.
  {
    const valid1 = fs.readFileSync(path.join(FIXTURES_DIR, 'ecdsa.crt'), 'utf8');
    const valid2 = fs.readFileSync(path.join(FIXTURES_DIR, 'rsa.crt'), 'utf8');
    const garbage = Buffer.from('not really a certificate').toString('base64');
    const laced = Buffer.from(
      valid1 + '\n-----BEGIN CERTIFICATE-----\n' + garbage + '\n-----END CERTIFICATE-----\n\n' + valid2,
    ).toString('base64');
    const patched = await parseCertificateBundle(laced, {
      namespace: 'x',
      name: 'laced-bundle',
    });
    check('garbage block skipped, valid neighbours kept', patched.length, 2);
    check('ordering preserved: first valid cert before garbage', patched[0]?.subject, 'CN=ecdsa-test');
    check('ordering preserved: second valid cert after garbage', patched[1]?.subject, 'CN=rsa-test');
    check('no PQ misclassification from garbage', patched.every((c) => !c.isPqSignature), true);
  }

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
  check('unknown version -> NO default (no guessing)', defaultTlsProfileForOcp(0) === undefined, true);
  check('unreadable cluster, unset profile -> min Unknown', resolveTlsVersions(undefined, undefined).minVersion, 'Unknown');
  check('unreadable cluster, unset profile -> max Unknown', resolveTlsVersions(undefined, undefined).maxVersion, 'Unknown');
  check('unreadable cluster, explicit profile still resolves', resolveTlsVersions({ type: 'Modern' }, undefined).minVersion, 'TLS1.3');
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

  console.log('=== TLS profile resolution matrix ===');
  check('Old profile -> min TLS 1.0', resolveTlsVersions({ type: 'Old' }, 'Modern').minVersion, 'TLS1.0');
  check('Intermediate profile -> min TLS 1.2', resolveTlsVersions({ type: 'Intermediate' }, 'Modern').minVersion, 'TLS1.2');
  check('Modern profile -> min TLS 1.3', resolveTlsVersions({ type: 'Modern' }, 'Intermediate').minVersion, 'TLS1.3');
  check('all named profiles -> max TLS 1.3', resolveTlsVersions({ type: 'Old' }).maxVersion, 'TLS1.3');
  check('Custom with VersionTLS12 -> min 1.2', resolveTlsVersions({ type: 'Custom', custom: { minTLSVersion: 'VersionTLS12' } }).minVersion, 'TLS1.2');
  check('Custom with VersionTLS13 -> min 1.3', resolveTlsVersions({ type: 'Custom', custom: { minTLSVersion: 'VersionTLS13' } }).minVersion, 'TLS1.3');
  check('Custom max is uncapped at 1.3', resolveTlsVersions({ type: 'Custom', custom: { minTLSVersion: 'VersionTLS12' } }).maxVersion, 'TLS1.3');
  check('unknown VersionTLS string -> Unknown', resolveTlsVersions({ type: 'Custom', custom: { minTLSVersion: 'VersionTLS99' } }).minVersion, 'Unknown');
  check('compareTlsVersions: 1.3 > 1.2', resolveTlsVersions({ type: 'Modern' }).minVersion > resolveTlsVersions({ type: 'Intermediate' }).minVersion, true);

  console.log('=== cipher-scan secondary signal ===');
  const { detectMlKemInCipherConfig } = require('../.test-build/utils/pqDetection.js');
  check('PQ group in custom ciphers -> detected', detectMlKemInCipherConfig(['X25519MLKEM768']).available, true);
  check('classical-only cipher list -> not detected', detectMlKemInCipherConfig(['ECDHE-RSA-AES128-GCM-SHA256']).available, false);
  check('empty cipher list -> not detected', detectMlKemInCipherConfig([]).available, false);

  console.log('=== policy PQ utils ===');
  const { cryptoPolicyEnablesPq, aggregateReadiness, isMlDsaSignature, isMlKemKey } = require('../.test-build/utils/pqDetection.js');
  check('DEFAULT policy -> no PQ', cryptoPolicyEnablesPq('DEFAULT'), false);
  check('DEFAULT:+PQ -> PQ enabled', cryptoPolicyEnablesPq('DEFAULT:+PQ'), true);
  check('FUTURE:+PQ -> PQ enabled', cryptoPolicyEnablesPq('FUTURE:+PQ'), true);
  check('FIPS -> no PQ by default', cryptoPolicyEnablesPq('FIPS'), false);
  check('unknown policy with PQ modifier -> PQ enabled', cryptoPolicyEnablesPq('CUSTOM-THING:PQ-TRANSITION'), true);
  check('unknown policy plain -> no PQ', cryptoPolicyEnablesPq('SOME-POLICY'), false);

  check('aggregateReadiness([]) -> unknown', aggregateReadiness([]), 'unknown');
  check('aggregateReadiness all true -> ready', aggregateReadiness([true, true]), 'ready');
  check('aggregateReadiness mixed -> partial', aggregateReadiness([true, false]), 'partial');
  check('aggregateReadiness none -> not-ready', aggregateReadiness([false]), 'not-ready');

  console.log('=== PQ algorithm name variants ===');
  check("isMlDsaSignature('ML-DSA-87') by name", isMlDsaSignature('ML-DSA-87'), true);
  check("isMlDsaSignature('MLDSA44') compact form", isMlDsaSignature('MLDSA44'), true);
  check("isMlDsaSignature('MLDSA65-ECDSA-P384') composite", isMlDsaSignature('MLDSA65-ECDSA-P384'), true);
  check("isMlDsaSignature('ECDSA') -> false", isMlDsaSignature('ECDSA'), false);
  check("isMlKemKey('ML-KEM-768')", isMlKemKey('ML-KEM-768'), true);
  check("isMlKemKey('X25519Kyber768Draft00') legacy draft name", isMlKemKey('X25519Kyber768Draft00'), true);
  check("isMlKemKey('RSA') -> false", isMlKemKey('RSA'), false);

  console.log('=== role extraction edges ===');
  check('extractNodeRoles(undefined) -> []', extractNodeRoles(undefined), []);
  check('extractNodeRoles without role labels -> []', extractNodeRoles({ 'kubernetes.io/hostname': 'a' }), []);

  console.log('=== ML-KEM inference: fallbacks and mixed tiers ===');
  // Unlabelled node (no node-role labels): component pools must fall back
  // to all nodes rather than silently reporting nothing.
  const unlabelledNode = { ...node98, nodeName: 'unlabelled-1', roles: [] };
  const inferredUnlabelled = applyMlKemInference(components, [unlabelledNode]);
  check('unlabelled nodes -> fallback pool still infers', inferredUnlabelled.find((c) => c.component === 'apiserver').mlKemEnabled, true);

  // Unknown OS nodes and no capable nodes -> 'unknown', not a wrong 'not-ready'.
  const unknownNode = { ...node98, nodeName: 'weird-1', roles: ['master'], pqKemStatus: 'unknown', pqKemReason: 'Cannot parse OS version' };
  const inferredUnknown = applyMlKemInference(components, [unknownNode]);
  check('unknown-tier nodes -> readiness unknown', inferredUnknown.find((c) => c.component === 'apiserver').pqReadiness, 'unknown');

  // Mixed exactly-capable + unknown: capable wins.
  const inferredMixed = applyMlKemInference(components, [node98, unknownNode]);
  check('capable + unknown nodes -> uses the capable one', inferredMixed.find((c) => c.component === 'apiserver').mlKemEnabled, true);

  console.log('=== INTEGRATION: validation cluster (OpenShift 5.0.3 — live-verified values) ===');
  // Mirrors the full pipeline of useTlsProfiles -> applyMlKemInference ->
  // computePqReadiness against the real cluster state we probed:
  // apiserver Modern, ingress profile unset -> platform default Modern on
  // OCP 5, single RHCOS 9.8 node, classical certificates.
  const { computePqReadiness } = require('../.test-build/utils/pqReadiness.js');

  const ocp5Major = parseOcpMajor('5.0.3');
  const ocp5Default = defaultTlsProfileForOcp(ocp5Major);

  const apiserverV = resolveTlsVersions({ type: 'Modern' }, ocp5Default);
  const ingressV = resolveTlsVersions(undefined, ocp5Default); // unset profile
  const etcdMin = ocp5Default === 'Modern' ? 'TLS1.3' : 'TLS1.2'; // mirrors hook's etcd row
  const ecdsaCerts = await loadFixture('ecdsa.crt');

  const clusterComponents = [
    { name: 'API Server', component: 'apiserver', tlsMinVersion: apiserverV.minVersion, tlsMaxVersion: apiserverV.maxVersion,
      cipherSuites: [], mlKemAvailable: false, mlKemEnabled: false, mlDsaAvailable: false, mlDsaEnabled: false,
      pqReadiness: 'not-ready', notes: 'TLS profile: Modern' },
    { name: 'Ingress: default', component: 'ingress', tlsMinVersion: ingressV.minVersion, tlsMaxVersion: ingressV.maxVersion,
      cipherSuites: [], mlKemAvailable: false, mlKemEnabled: false, mlDsaAvailable: false, mlDsaEnabled: false,
      pqReadiness: 'not-ready', notes: `Using platform default profile (${ocp5Default})` },
    { name: 'etcd', component: 'etcd', tlsMinVersion: etcdMin, tlsMaxVersion: 'TLS1.3',
      cipherSuites: [], mlKemAvailable: false, mlKemEnabled: false, mlDsaAvailable: false, mlDsaEnabled: false,
      pqReadiness: 'not-ready', notes: 'etcd TLS is managed by the etcd operator' },
  ];

  const inferredCluster = applyMlKemInference(clusterComponents, [node98]);
  const summary5 = computePqReadiness({ components: inferredCluster, certificates: ecdsaCerts, nodePolicies: [node98] });

  check('5.0.3 cluster: apiserver ML-KEM ready (live-verified)', inferredCluster.find((c) => c.component === 'apiserver').pqReadiness, 'ready');
  check('5.0.3 cluster: ingress resolves Modern -> ML-KEM ready (was Partial under 4.x default)',
    inferredCluster.find((c) => c.component === 'ingress').pqReadiness, 'ready');
  check('5.0.3 cluster: etcd version-aware min 1.3 -> ML-KEM ready', inferredCluster.find((c) => c.component === 'etcd').pqReadiness, 'ready');
  check('5.0.3 cluster: TLS readiness green (1.3 minimum everywhere, probed)', summary5.tlsReadiness, 'ready');
  check('5.0.3 cluster: ML-KEM readiness green', summary5.mlKemReadiness, 'ready');
  check('5.0.3 cluster: ML-KEM enabled count 3 of 3', summary5.mlKemEnabledCount, 3);
  check('5.0.3 cluster: ML-DSA not-ready (certificates are classical)', summary5.mlDsaReadiness, 'not-ready');
  check('5.0.3 cluster: 3 components at TLS 1.3 minimum', summary5.tls13Count, 3);
  check('5.0.3 cluster: 1 PQ-capable node of 1', summary5.pqNodeCount, 1);

  console.log('=== INTEGRATION: legacy cluster (OCP 4.19, RHCOS 9.4) ===');
  const ocp4Default = defaultTlsProfileForOcp(parseOcpMajor('4.19.0'));
  check('4.19 platform default stays Intermediate', ocp4Default, 'Intermediate');

  const legacyIngressV = resolveTlsVersions(undefined, ocp4Default); // unset -> Intermediate
  check('4.x unset ingress -> min TLS 1.2 (no behavior regression for 4.x)', legacyIngressV.minVersion, 'TLS1.2');

  const legacyEtcdMin = ocp4Default === 'Modern' ? 'TLS1.3' : 'TLS1.2';
  const legacyComponents = [
    { name: 'API Server', component: 'apiserver', tlsMinVersion: 'TLS1.3', tlsMaxVersion: 'TLS1.3',
      cipherSuites: [], mlKemAvailable: false, mlKemEnabled: false, mlDsaAvailable: false, mlDsaEnabled: false,
      pqReadiness: 'not-ready', notes: 'TLS profile: Modern' },
    { name: 'Ingress: default', component: 'ingress', tlsMinVersion: legacyIngressV.minVersion, tlsMaxVersion: legacyIngressV.maxVersion,
      cipherSuites: [], mlKemAvailable: false, mlKemEnabled: false, mlDsaAvailable: false, mlDsaEnabled: false,
      pqReadiness: 'not-ready', notes: 'default' },
    { name: 'etcd', component: 'etcd', tlsMinVersion: legacyEtcdMin, tlsMaxVersion: 'TLS1.3',
      cipherSuites: [], mlKemAvailable: false, mlKemEnabled: false, mlDsaAvailable: false, mlDsaEnabled: false,
      pqReadiness: 'not-ready', notes: 'etcd' },
  ];

  const inferredLegacyCluster = applyMlKemInference(legacyComponents, [node94]);
  const summary4 = computePqReadiness({ components: inferredLegacyCluster, certificates: ecdsaCerts, nodePolicies: [node94] });

  check('4.x + RHCOS 9.4: ML-KEM not-ready (nodes predate OpenSSL 3.5)', summary4.mlKemReadiness, 'not-ready');
  check('4.x + RHCOS 9.4: TLS readiness partial (Mixed 1.3/1.2 minimums)', summary4.tlsReadiness, 'partial');

  console.log('=== secret fingerprint (watch-churn dedup contract) ===');
  // The fingerprint underpins the useCertificates effect: it must be stable
  // when the console SDK re-emits identical data under a new array identity
  // (watch churn), and must change when resourceVersions actually change.
  // Returning the key unchanged while a parse is in flight was the cold-load
  // empty-inventory bug — the effects contract is documented in the hook.
  const { computeSecretsFingerprint } = require('../.test-build/utils/secretFingerprint.js');

  const secretA = { metadata: { namespace: 'ns1', name: 'cert-a', resourceVersion: '100' } };
  const secretB = { metadata: { namespace: 'ns2', name: 'cert-b', resourceVersion: '200' } };

  check('empty list -> empty fingerprint', computeSecretsFingerprint([]), '');
  check(
    'identical content, new array identity -> same fingerprint (watch churn)',
    computeSecretsFingerprint([secretA, secretB]),
    computeSecretsFingerprint([secretA, secretB]),
  );
  check(
    'ordering does not change the fingerprint',
    computeSecretsFingerprint([secretA, secretB]) ===
      computeSecretsFingerprint([secretB, secretA]),
    true,
  );
  check(
    'resourceVersion change -> new fingerprint (re-parse required)',
    computeSecretsFingerprint([
      { metadata: { namespace: 'ns1', name: 'cert-a', resourceVersion: '101' } },
    ]) !== computeSecretsFingerprint([secretA]),
    true,
  );
  check(
    'new secret -> new fingerprint',
    computeSecretsFingerprint([secretA, secretB]) !==
      computeSecretsFingerprint([secretA]),
    true,
  );

  console.log('=== live probe summary and ordering ===');
  const { summarizeProbe, orderProbeResults } = require('../.test-build/utils/tlsProbe.js');

  const probeResults = [
    { id: 'service/a/x:443', verdict: 'pq-ready' },
    { id: 'service/b/y:8443', verdict: 'legacy-tls12' },
    { id: 'route/c/z', verdict: 'modern-tls13' },
    { id: 'route/d/w', verdict: 'unreachable' },
    { id: 'service/e/v:443', verdict: 'legacy-tls12' },
  ];

  check('summary counts total', summarizeProbe(probeResults).total, 5);
  check('summary counts legacy (the headline)', summarizeProbe(probeResults).legacyTls12, 2);
  check('summary flags hasLegacy', summarizeProbe(probeResults).hasLegacy, true);
  check('summary counts pq-ready', summarizeProbe(probeResults).pqReady, 1);
  check('empty results -> no legacy', summarizeProbe([]).hasLegacy, false);
  check(
    'ordering: worst-first (legacy leads)',
    orderProbeResults(probeResults).map((r) => r.verdict).slice(0, 2),
    ['legacy-tls12', 'legacy-tls12'],
  );
  check(
    'ordering: pq-ready sorted last',
    orderProbeResults(probeResults).map((r) => r.verdict)[4],
    'pq-ready',
  );

  console.log('');
  if (failures > 0) {
    console.error(`${failures} detection check(s) FAILED`);
    process.exit(1);
  }
  console.log(`All detection checks passed (${passed} checks).`);
})();
