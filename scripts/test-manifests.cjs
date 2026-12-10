/**
 * Manifest and configuration consistency checks.
 *
 * Two threat models covered here:
 *
 * 1. DRIFT: the nginx configuration exists in three places (deploy/nginx.conf
 *    baked into the image, the inline ConfigMap in deploy/deployment.yaml
 *    which overrides it at runtime, and the docs). A scripted edit once
 *    broke the inline copy (commit b9d3534) and the copies had silently
 *    drifted. The test asserts byte-identity plus the security properties
 *    (TLS 1.3-only, ML-KEM curve list, sidecar proxy).
 *
 * 2. SILENT WIDENING: this is a security-posture repo; a careless future
 *    edit that widened the prober's ClusterRole, dropped the pod
 *    securityContext, or pointed images at an unpinned tag should fail
 *    here — not ship.
 *
 * Run via: npm run test:manifests
 */

const fs = require('fs');
const path = require('path');
const yaml = require('js-yaml');

const ROOT = path.join(__dirname, '..');

let failures = 0;
let passed = 0;

function check(label, ok, detail) {
  if (!ok) failures++;
  else passed++;
  console.log(
    `  ${ok ? 'PASS' : 'FAIL'}  ${label}` + (ok || !detail ? '' : `\n         ${detail}`),
  );
}

function docs(rel) {
  return yaml.loadAll(fs.readFileSync(path.join(ROOT, rel), 'utf8'));
}

// ===========================================================================
// Part 1 — nginx configuration copies
// ===========================================================================

function extractInlineNginxConf(yamlText) {
  const lines = yamlText.split('\n');
  const idx = lines.findIndex((l) => l.trim() === 'nginx.conf: |');
  if (idx === -1) return null;

  let baseIndent = null;
  const out = [];
  for (const line of lines.slice(idx + 1)) {
    if (line.trim() === '') {
      out.push('');
      continue;
    }
    if (baseIndent === null) {
      baseIndent = line.match(/^ */)[0].length;
    }
    if (!line.startsWith(' '.repeat(baseIndent))) break;
    out.push(line.slice(baseIndent));
  }
  while (out.length && out[out.length - 1] === '') out.pop();
  return out.join('\n');
}

console.log('=== nginx configuration copies ===');

const fileConf = fs.readFileSync(path.join(ROOT, 'deploy/nginx.conf'), 'utf8').replace(/\s+$/, '');
const deploymentYaml = fs.readFileSync(path.join(ROOT, 'deploy/deployment.yaml'), 'utf8');
const inlineConf = extractInlineNginxConf(deploymentYaml);

check('inline ConfigMap found in deployment.yaml', inlineConf !== null);
if (inlineConf !== null) {
  check(
    'inline ConfigMap identical to deploy/nginx.conf',
    inlineConf === fileConf,
    'drift between the baked copy and the runtime copy!',
  );
}
check(
  'nginx listens on TLS 1.3 only (self-audit regression)',
  /ssl_protocols TLSv1\.3;/.test(fileConf) && !/TLSv1\.2/.test(fileConf),
);
check(
  'nginx offers the ML-KEM hybrid group explicitly',
  /ssl_ecdh_curve X25519MLKEM768:/.test(fileConf),
);
check(
  'nginx proxies /probe/ to the sidecar on localhost only',
  /location \/probe\/ \{[\s\S]*proxy_pass http:\/\/127\.0\.0\.1:8080\//.test(fileConf),
);

// ===========================================================================
// Part 2 — security posture of the manifests
// ===========================================================================

console.log('=== prober RBAC (must be exactly this narrow) ===');

const rbacDocs = docs('deploy/rbac.yaml');
const role = rbacDocs.find((d) => d && d.kind === 'ClusterRole');
const binding = rbacDocs.find((d) => d && d.kind === 'ClusterRoleBinding');
const sa = rbacDocs.find((d) => d && d.kind === 'ServiceAccount');

const expectedRules = [
  { apiGroups: [''], resources: ['services'], verbs: ['get', 'list'] },
  { apiGroups: ['route.openshift.io'], resources: ['routes'], verbs: ['get', 'list'] },
];

check(
  'ClusterRole rules are exactly services+routes get/list',
  JSON.stringify(role?.rules) === JSON.stringify(expectedRules),
  `actual rules: ${JSON.stringify(role?.rules)}`,
);
check(
  'ClusterRole grants no secrets/pods/write access (invariant)',
  JSON.stringify(role?.rules).indexOf('secrets') === -1 &&
    JSON.stringify(role?.rules).indexOf('pods') === -1 &&
    JSON.stringify(role?.rules).indexOf('create') === -1 &&
    JSON.stringify(role?.rules).indexOf('update') === -1 &&
    JSON.stringify(role?.rules).indexOf('delete') === -1,
);
check('binding roleRef points at the prober role', binding?.roleRef?.name === 'crypto-dashboard-tls-prober');
check(
  'binding subject is the prober ServiceAccount in crypto-dashboard',
  binding?.subjects?.[0]?.kind === 'ServiceAccount' &&
    binding?.subjects?.[0]?.name === 'crypto-dashboard-prober' &&
    binding?.subjects?.[0]?.namespace === 'crypto-dashboard',
);
check('ServiceAccount name', sa?.metadata?.name === 'crypto-dashboard-prober');

console.log('=== deployment pod security posture ===');

const deployDocs = docs('deploy/deployment.yaml');
const deployment = deployDocs.find((d) => d && d.kind === 'Deployment');
const podSpec = deployment?.spec?.template?.spec;

check(
  'pod runs as non-root with RuntimeDefault seccomp',
  podSpec?.securityContext?.runAsNonRoot === true &&
    podSpec?.securityContext?.seccompProfile?.type === 'RuntimeDefault',
);
for (const c of podSpec?.containers ?? []) {
  check(
    `container "${c.name}": no privilege escalation, all caps dropped`,
    c.securityContext?.allowPrivilegeEscalation === false &&
      c.securityContext?.capabilities?.drop?.[0] === 'ALL',
  );
}
check(
  'pod uses the prober ServiceAccount',
  podSpec?.serviceAccountName === 'crypto-dashboard-prober',
);
check(
  'exactly the two expected containers',
  JSON.stringify(podSpec?.containers.map((c) => c.name)) ===
    JSON.stringify(['crypto-dashboard', 'tls-prober']),
);
for (const c of podSpec?.containers ?? []) {
  check(
    `container "${c.name}": image is a pinned quay.io reference`,
    /^quay\.io\/xsgordon\/[\w-]+:v\d+\.\d+\.\d+$/.test(c.image),
    `image: ${c.image}`,
  );
}

console.log('');
if (failures) {
  console.error(`${failures} manifest/config check(s) FAILED`);
  process.exit(1);
}
console.log(`All manifest and configuration checks passed (${passed} checks).`);
