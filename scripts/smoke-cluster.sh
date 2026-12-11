#!/usr/bin/env bash
# Cluster smoke test for the crypto dashboard plugin — the release
# verification ritual, scripted.
#
# Everything the day-long session verified by hand after each release:
# rollout health, version consistency (package.json vs image tags vs
# served manifest), prober health, server-authoritative scan triggering,
# our OWN service's ML-KEM posture (dogfood), TLS 1.2 rejection, the
# forced-group handshake, and loopback-only enforcement of the prober
# listener from a second pod.
#
# Usage:
#   scripts/smoke-cluster.sh [--apply] [--version X.Y.Z]
#
#   --apply        run `oc apply` for rbac.yaml, deployment.yaml and
#                  consoleplugin.yaml and wait for rollout first
#   --version      expected version (default: consolePlugin.version
#                  from package.json)
#
# Requires: oc (authenticated), node, and a deployed plugin.
# Exit code: 0 iff every check passes. Runs all checks even after a
# failure so one invocation reports the full state.
#
# NOT part of `npm test` or CI — it needs a live cluster.

set -uo pipefail

NS="crypto-dashboard"
DEPLOY="crypto-dashboard"
APPLY=0
EXPECTED_VERSION="$(node -e "console.log(require('./package.json').consolePlugin.version)")"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --apply) APPLY=1; shift ;;
    --version) EXPECTED_VERSION="$2"; shift 2 ;;
    *) echo "unknown flag: $1"; exit 2 ;;
  esac
done

PASS=0
FAIL=0

check() { # check <label> <ok:0|1> [detail]
  if [[ "$2" == "0" ]]; then
    PASS=$((PASS+1)); echo "  PASS  $1"
  else
    FAIL=$((FAIL+1)); echo "  FAIL  $1"
    [[ -n "${3:-}" ]] && echo "        $3"
  fi
}

jsonpath() { oc get "$@" 2>/dev/null; }

# --- preflight -----------------------------------------------------------
command -v oc >/dev/null || { echo "oc not in PATH"; exit 2; }
# Absolute path: `timeout` + execvp PATH resolution is unreliable in some
# non-interactive environments even when `oc` runs fine unadorned.
OC="$(command -v oc)"

WHOAMI="$(oc whoami 2>/dev/null)" || { echo "not logged in / cluster unreachable"; exit 2; }
echo "== preflight: authenticated as ${WHOAMI} =="

if [[ "$APPLY" == "1" ]]; then
  echo "== applying manifests =="
  oc apply -f deploy/rbac.yaml >/dev/null 2>&1
  oc apply -f deploy/deployment.yaml >/dev/null 2>&1 || true
  oc apply -f deploy/consoleplugin.yaml >/dev/null 2>&1
  echo "== waiting for rollout =="
  oc rollout status "deployment/${DEPLOY}" -n "$NS" --timeout=300s >/dev/null 2>&1
fi

# --- deployment state ----------------------------------------------------
echo "== deployment state =="
READY="$(jsonpath "deployment/${DEPLOY}" -n "$NS" -o jsonpath='{.status.readyReplicas}')"
check "deployment has a ready replica" "$([[ "${READY:-0}" -ge 1 ]] && echo 0 || echo 1)" "readyReplicas=${READY:-<unset>}"

# Pick the newest pod WITHOUT a deletionTimestamp: early in a rollout both
# the terminating old pod and the new one match the label, and items[0]
# order is creation order — the OLD one. Probing it races termination.
POD="$(oc get pods -n "$NS" -l app="$DEPLOY" -o json 2>/dev/null | node -e "
let d='';process.stdin.on('data',c=>d+=c);process.stdin.on('end',()=>{
  const items=(JSON.parse(d).items||[])
    .filter(p=>!p.metadata.deletionTimestamp && p.status.phase==='Running')
    .sort((a,b)=>String(a.metadata.creationTimestamp).localeCompare(String(b.metadata.creationTimestamp)));
  console.log(items.length?items[items.length-1].metadata.name:'');
})")"
check "plugin pod found (newest running)" "$([[ -n "$POD" ]] && echo 0 || echo 1)"

if [[ -n "$POD" ]]; then
  C0="$(oc get "pod/${POD}" -n "$NS" -o jsonpath='{.spec.containers[0].image}')"
  C1="$(oc get "pod/${POD}" -n "$NS" -o jsonpath='{.spec.containers[1].image}')"
  check "frontend image is the quay v${EXPECTED_VERSION} release" \
    "$([[ "$C0" == "quay.io/xsgordon/openshift-console-crypto-plugin:v${EXPECTED_VERSION}" ]] && echo 0 || echo 1)" "$C0"
  check "prober image is the quay v${EXPECTED_VERSION} release" \
    "$([[ "$C1" == "quay.io/xsgordon/openshift-console-crypto-plugin-tls-prober:v${EXPECTED_VERSION}" ]] && echo 0 || echo 1)" "$C1"
fi

# --- plugin identity -----------------------------------------------------
echo "== plugin identity =="
MANIFEST_VERSION="$(oc exec -n "$NS" "deploy/${DEPLOY}" -c crypto-dashboard -- \
  curl -sk https://localhost:9443/plugin-manifest.json 2>/dev/null | \
  node -e "let d='';process.stdin.on('data',c=>d+=c);process.stdin.on('end',()=>{try{console.log(JSON.parse(d).version)}catch(e){console.log('parse-error')}})")"
check "served plugin manifest is v${EXPECTED_VERSION}" \
  "$([[ "$MANIFEST_VERSION" == "$EXPECTED_VERSION" ]] && echo 0 || echo 1)" "served: ${MANIFEST_VERSION:-<none>}"

consoleplugin="$(oc get consoleplugin crypto-dashboard --no-headers 2>/dev/null | wc -l)"
check "ConsolePlugin CR registered" "$([[ "$consoleplugin" -ge 1 ]] && echo 0 || echo 1)"

# --- prober health + scan ------------------------------------------------
echo "== prober =="
HEALTH="$(oc exec -n "$NS" "deploy/${DEPLOY}" -c tls-prober -- \
  python3 -c "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=5).read().decode())" 2>/dev/null)"
check "prober healthz" "$([[ "$HEALTH" == *'"ok": true'* ]] && echo 0 || echo 1)" "${HEALTH:-<none>}"

# Plain GET exercises the server-authoritative self-start (idle) or reads
# the existing state. Poll until complete (bounded).
RESULTS="$(oc exec -n "$NS" "deploy/${DEPLOY}" -c crypto-dashboard -- \
  curl -sk --max-time 20 "https://localhost:9443/probe/results" 2>/dev/null)"
for _ in $(seq 1 36); do # ~3 min ceiling
  STATUS="$(echo "$RESULTS" | node -e "let d='';process.stdin.on('data',c=>d+=c);process.stdin.on('end',()=>{try{console.log(JSON.parse(d).status)}catch(e){console.log('parse-error')}})")"
  [[ "$STATUS" == "complete" ]] && break
  [[ "$STATUS" == "parse-error" || -z "$STATUS" ]] && break
  sleep 5
  RESULTS="$(oc exec -n "$NS" "deploy/${DEPLOY}" -c crypto-dashboard -- \
    curl -sk --max-time 20 "https://localhost:9443/probe/results" 2>/dev/null)"
done

TC="$(echo "$RESULTS" | node -e "let d='';process.stdin.on('data',c=>d+=c);process.stdin.on('end',()=>{try{console.log(JSON.parse(d).targetCount)}catch(e){console.log('0')}})")"
RC="$(echo "$RESULTS" | node -e "let d='';process.stdin.on('data',c=>d+=c);process.stdin.on('end',()=>{try{console.log(JSON.parse(d).results.length)}catch(e){console.log('0')}})")"
check "scan completed with results" "$([[ "$STATUS" == "complete" && "$RC" -gt 0 ]] && echo 0 || echo 1)" "status=${STATUS:-<none>} targets=${TC} results=${RC}"
check "scan enumerated targets" "$([[ "$TC" -gt 0 ]] && echo 0 || echo 1)"

# --- dogfood: our own service's posture -----------------------------------
echo "== dogfood: crypto-dashboard service =="
OURS="$(echo "$RESULTS" | node -e "
let d='';process.stdin.on('data',c=>d+=c);process.stdin.on('end',()=>{
  try { const r=JSON.parse(d).results.find(x=>x.namespace==='crypto-dashboard');
        console.log((r?r.verdict:'missing')+' '+(r&&r.negotiatedGroup?r.negotiatedGroup:'-')) }
  catch(e){ console.log('parse-error -') }})")"
OURS_VERDICT="${OURS%% *}"
OURS_GROUP="${OURS#* }"
check "own service verdict is pq-ready" "$([[ "$OURS_VERDICT" == "pq-ready" ]] && echo 0 || echo 1)" "verdict=${OURS_VERDICT}"
check "own service negotiates X25519MLKEM768" "$([[ "$OURS_GROUP" == "X25519MLKEM768" ]] && echo 0 || echo 1)" "group=${OURS_GROUP}"

# --- TLS posture of our own nginx -----------------------------------------
echo "== our own TLS posture =="
T12="$(oc exec -n "$NS" "deploy/${DEPLOY}" -c crypto-dashboard -- \
  openssl s_client -connect localhost:9443 -servername crypto-dashboard.crypto-dashboard.svc -tls1_2 </dev/null 2>&1 | \
  grep -c 'tlsv1 alert protocol version')"
check "nginx rejects TLS 1.2 (protocol-version alert)" "$([[ "$T12" -ge 1 ]] && echo 0 || echo 1)"

GROUP="$(oc exec -n "$NS" "deploy/${DEPLOY}" -c crypto-dashboard -- \
  openssl s_client -connect localhost:9443 -servername crypto-dashboard.crypto-dashboard.svc -groups X25519MLKEM768 </dev/null 2>&1 | \
  grep -oE 'Negotiated TLS1.3 group: [A-Za-z0-9]+' | head -1)"
check "nginx negotiates the ML-KEM hybrid when forced" \
  "$([[ "$GROUP" == *"X25519MLKEM768" ]] && echo 0 || echo 1)" "${GROUP:-<no group negotiated>}"

# --- loopback enforcement (from a second pod) -----------------------------
echo "== prober listener containment =="
POD_IP="$(oc get "pod/${POD}" -n "$NS" -o jsonpath='{.status.podIP}')"
# The helper pod must satisfy restricted:latest PodSecurity standards ---
# our own deployment does since the security review; the probe helper
# should hold itself to the same bar. NOTE: --overrides REPLACEs the
# container spec wholesale (no deep merge) — the image AND the command
# must both be restated inside, or the pod silently runs the image's
# default CMD (the prober itself, which never exits).
NETCHECK_OVERRIDES="$(node -e '
const script = `import urllib.request
try:
    r = urllib.request.urlopen("http://` + process.argv[2] + `:8080/results", timeout=5)
    print("REACHABLE-BAD " + str(r.status))
except Exception as e:
    print("REFUSED-GOOD " + type(e).__name__)`;
const overrides = {
  spec: {
    containers: [{
      name: "smoke-netcheck",
      image: process.argv[1],
      imagePullPolicy: "IfNotPresent",
      command: ["python3", "-c", script],
      securityContext: {
        allowPrivilegeEscalation: false,
        capabilities: { drop: ["ALL"] },
        runAsNonRoot: true,
        seccompProfile: { type: "RuntimeDefault" },
      },
    }],
  },
};
console.log(JSON.stringify(overrides));
' "$C1" "$POD_IP")"
# Capture oc run's output to completion BEFORE grepping: piping oc into
# `grep | head -1` let head close the pipe after the first match, SIGPIPE
# killed oc run mid-flight, and its --rm cleanup never ran — leaving a
# smoke-netcheck-$$ pod behind on every run.
NETCHECK_RAW="$(timeout 180 "$OC" run -n "$NS" "smoke-netcheck-$$" --rm -i --restart=Never \
  --image="$C1" --overrides="$NETCHECK_OVERRIDES" 2>&1)"
if [[ "$NETCHECK_RAW" != *"REFUSED-GOOD"* ]]; then
  echo "netcheck raw output: $NETCHECK_RAW"
fi
NETCHECK="$(grep -oE 'REFUSED-GOOD [A-Za-z]+' <<<"$NETCHECK_RAW" | head -1)"
check "pod-network access to prober :8080 is refused" \
  "$([[ "$NETCHECK" == *"REFUSED-GOOD"* ]] && echo 0 || echo 1)" "${NETCHECK:-<no result>}"
# Belt and braces: if the timeout killed oc run before its --rm could
# fire, remove the pod by its deterministic name.
"$OC" delete pod "smoke-netcheck-$$" -n "$NS" --ignore-not-found --wait=false >/dev/null 2>&1 || true

# --- summary --------------------------------------------------------------
echo ""
if [[ "$FAIL" -gt 0 ]]; then
  echo "SMOKE FAILED: ${FAIL} failed, ${PASS} passed"
  exit 1
fi
echo "SMOKE PASSED: ${PASS} checks"
