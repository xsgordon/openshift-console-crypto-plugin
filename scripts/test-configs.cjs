/**
 * Config-consistency checks: the nginx configuration exists in three
 * places (deploy/nginx.conf baked into the image, the inline ConfigMap in
 * deploy/deployment.yaml which overrides it at runtime, and the docs).
 * They must be IDENTICAL — a real drift incident shipped once
 * (commit b9d3534: a scripted edit broke the inline copy's block-scalar
 * indentation and made the manifest unparseable).
 *
 * Run via: npm run test:configs
 */

const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..');

let failures = 0;

function check(label, ok, detail) {
  if (!ok) failures++;
  console.log(
    `  ${ok ? 'PASS' : 'FAIL'}  ${label}` + (ok || !detail ? '' : `\n         ${detail}`),
  );
}

function read(rel) {
  return fs.readFileSync(path.join(ROOT, rel), 'utf8');
}

// --- Extract the inline nginx.conf from the deployment ConfigMap -------
// The ConfigMap is a YAML block scalar under `nginx.conf: |`. Base indent
// is detected from the first content line (4 spaces in our manifest), so
// nested lines keep their relative indentation.
function extractInlineNginxConf(yaml) {
  const lines = yaml.split('\n');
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
    if (!line.startsWith(' '.repeat(baseIndent))) break; // dedent ends block
    out.push(line.slice(baseIndent));
  }
  while (out.length && out[out.length - 1] === '') out.pop();
  return out.join('\n');
}

const fileConf = read('deploy/nginx.conf').replace(/\s+$/, '');
const inlineConf = extractInlineNginxConf(read('deploy/deployment.yaml'));

console.log('=== nginx configuration copies ===');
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
  'nginx proxies /probe/ to the sidecar',
  /location \/probe\/ \{/.test(fileConf),
);

console.log('');
if (failures) {
  console.error(`${failures} config check(s) FAILED`);
  process.exit(1);
}
console.log('All config consistency checks passed.');
