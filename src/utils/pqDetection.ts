/**
 * Post-quantum algorithm detection utilities.
 *
 * Determines whether a given TLS configuration, certificate, or node
 * crypto policy supports ML-KEM (key encapsulation) or ML-DSA (signatures).
 *
 * ML-KEM note (validated live on OpenShift 5.0.3 / RHCOS 9.8): hybrid key
 * exchange groups such as X25519MLKEM768 are TLS 1.3 *named groups*. They
 * do NOT appear in cipher-suite lists, and the OpenShift tlsSecurityProfile
 * API exposes only cipher suites (and only for Custom profiles). Therefore
 * ML-KEM availability is inferred from node facts instead: the OS image of
 * the nodes serving each component (RHCOS/RHEL >= 9.8 ships OpenSSL 3.5,
 * whose DEFAULT crypto policy enables the hybrid groups) combined with the
 * component's TLS 1.3 support.
 */

import type { ReadinessStatus, ComponentCryptoStatus, NodeCryptoPolicy } from '@/models/types';
import { compareTlsVersions } from './tlsProfiles';
import {
  ML_KEM_KEY_EXCHANGE_GROUPS,
  ML_DSA_SIGNATURE_NAMES,
  ML_DSA_OIDS,
  ML_KEM_OIDS,
  CRYPTO_POLICY_PQ_SUPPORT,
} from './constants';

/**
 * Check whether any of the given cipher suites or key-exchange groups
 * include an ML-KEM hybrid group.
 *
 * Deliberately retained after the v0.2.x reviews even though it cannot
 * fire on today's OpenShift API (tlsSecurityProfile exposes cipher
 * *suites* only, and only for Custom profiles — TLS 1.3 named groups
 * cannot appear there): if a future API exposes group preferences in
 * this field (cf. OCPSTRAT-3145), this scan becomes the config-side
 * positive signal again. Primary detection is node-OS inference in
 * applyMlKemInference().
 */
export function detectMlKemInCipherConfig(
  ciphers: string[],
): { available: boolean; enabled: boolean } {
  const lowerCiphers = ciphers.map((c) => c.toLowerCase());
  const lowerGroups = ML_KEM_KEY_EXCHANGE_GROUPS.map((g) => g.toLowerCase());

  const available = lowerCiphers.some((c) =>
    lowerGroups.some((g) => c.includes(g)),
  );

  // If the group is listed in the config, it's both available and enabled
  return { available, enabled: available };
}

/**
 * Check whether a certificate signature algorithm is ML-DSA.
 */
export function isMlDsaSignature(algorithmName: string, oid?: string): boolean {
  if (oid && ML_DSA_OIDS[oid]) return true;
  const upper = algorithmName.toUpperCase().replace(/[-_\s]/g, '');
  return ML_DSA_SIGNATURE_NAMES.some(
    (name) => upper.includes(name.toUpperCase().replace(/[-_\s]/g, '')),
  );
}

/**
 * Check whether a key/certificate uses ML-KEM.
 */
export function isMlKemKey(algorithmName: string, oid?: string): boolean {
  if (oid && ML_KEM_OIDS[oid]) return true;
  const upper = algorithmName.toUpperCase().replace(/[-_\s]/g, '');
  return upper.includes('MLKEM') || upper.includes('KYBER');
}

/**
 * Determine whether a RHEL/CoreOS crypto policy level enables PQ algorithms.
 */
export function cryptoPolicyEnablesPq(policyLevel: string): boolean {
  // Exact match first
  if (policyLevel in CRYPTO_POLICY_PQ_SUPPORT) {
    return CRYPTO_POLICY_PQ_SUPPORT[policyLevel];
  }
  // Check for :+PQ sub-policy modifier
  if (policyLevel.includes(':+PQ') || policyLevel.includes(':PQ-TRANSITION')) {
    return true;
  }
  return false;
}

/**
 * Compute an aggregate readiness status from a list of boolean flags.
 *
 * - All true → "ready"
 * - Some true → "partial"
 * - None true → "not-ready"
 * - Empty list → "unknown"
 */
export function aggregateReadiness(flags: boolean[]): ReadinessStatus {
  if (flags.length === 0) return 'unknown';
  const trueCount = flags.filter(Boolean).length;
  if (trueCount === flags.length) return 'ready';
  if (trueCount > 0) return 'partial';
  return 'not-ready';
}

// ---------------------------------------------------------------------------
// Node OS inference
// ---------------------------------------------------------------------------

/**
 * Smallest RHCOS/RHEL release whose DEFAULT crypto policy enables ML-KEM
 * hybrid TLS 1.3 groups (ships OpenSSL 3.5). Validated empirically:
 * RHCOS 9.8 / OpenSSL 3.5.8 negotiates X25519MLKEM768 under DEFAULT.
 */
const PQ_KEM_MIN_RHCOS_MINOR = 8;
const PQ_KEM_MIN_RHEL_MAJOR = 10;

export interface NodePqInference {
  /** Parsed OS name (e.g. "RHCOS", "RHEL") or the raw string when unknown. */
  osName: string;
  /** Parsed major.minor version, e.g. "9.8". */
  osVersion?: string;
  /** Whether the OS supports ML-KEM hybrid TLS at all. */
  pqKemAvailable: boolean;
  /** Whether the OS baseline (DEFAULT policy) enables ML-KEM hybrid TLS. */
  pqKemEnabled: boolean;
  /** false when the OS image could not be parsed. */
  known: boolean;
  reason: string;
}

/**
 * Infer node-level ML-KEM hybrid TLS support from the node's OS image
 * string (status.nodeInfo.osImage, e.g.
 * "Red Hat Enterprise Linux CoreOS 9.8.20261124-0 (Plow)").
 */
export function inferNodePqCrypto(osImage: string | undefined): NodePqInference {
  if (!osImage) {
    return {
      osName: 'unknown',
      pqKemAvailable: false,
      pqKemEnabled: false,
      known: false,
      reason: 'No OS image reported',
    };
  }

  const isRhcos = /coreos/i.test(osImage);
  const osName = isRhcos ? 'RHCOS' : /red hat enterprise linux/i.test(osImage) ? 'RHEL' : osImage;

  const versionMatch = osImage.match(/(\d+)\.(\d+)/);
  if (!versionMatch) {
    return {
      osName,
      pqKemAvailable: false,
      pqKemEnabled: false,
      known: false,
      reason: `Cannot parse OS version from "${osImage}"`,
    };
  }

  const major = parseInt(versionMatch[1], 10);
  const minor = parseInt(versionMatch[2], 10);
  const osVersion = `${major}.${minor}`;

  // RHCOS >= 9.8 or RHEL >= 10: OpenSSL 3.5 in DEFAULT enables hybrid groups.
  const isPqBaseline =
    (isRhcos && (major >= PQ_KEM_MIN_RHEL_MAJOR || (major === 9 && minor >= PQ_KEM_MIN_RHCOS_MINOR))) ||
    (!isRhcos && major >= PQ_KEM_MIN_RHEL_MAJOR);

  return {
    osName,
    osVersion,
    pqKemAvailable: isPqBaseline,
    pqKemEnabled: isPqBaseline,
    known: true,
    reason: isPqBaseline
      ? `${osName} ${osVersion} ships OpenSSL 3.5+; DEFAULT policy enables ML-KEM hybrid TLS 1.3 groups`
      : `${osName} ${osVersion} predates default ML-KEM support (needs ${isRhcos ? 'RHCOS 9.8+ / OpenSSL 3.5' : 'RHEL 10+'})`,
  };
}

// ---------------------------------------------------------------------------
// Component-level ML-KEM inference
// ---------------------------------------------------------------------------

/** Node roles (from node-role.kubernetes.io/* labels) that serve each component. */
const COMPONENT_NODE_ROLES: Partial<Record<ComponentCryptoStatus['component'], string[]>> = {
  apiserver: ['master', 'control-plane'],
  etcd: ['master', 'control-plane'],
  ingress: ['worker'],
  // kubelet runs on every node; others handled case by case.
};

/** Extract the role suffix from node-role.kubernetes.io/* label keys. */
export function extractNodeRoles(labels: Record<string, string> | undefined): string[] {
  if (!labels) return [];
  return Object.keys(labels)
    .filter((k) => k.startsWith('node-role.kubernetes.io/'))
    .map((k) => k.slice('node-role.kubernetes.io/'.length))
    .filter(Boolean);
}

/**
 * Finalize per-component ML-KEM availability from node facts.
 *
 * A component is ML-KEM capable when the nodes that serve it run an OS with
 * a PQ-capable crypto baseline AND the component offers TLS 1.3 (hybrid
 * groups are TLS 1.3 only). When the component's minimum is TLS 1.3, PQ is
 * *enforced* for every connection ("ready"); a lower minimum means PQ is
 * offered but legacy clients can still negotiate classical-only TLS 1.2
 * ("partial").
 *
 * The raw cipher-suite scan result from useTlsProfiles is retained as a
 * secondary positive signal (some future API may expose groups there);
 * a component is also marked available if the scan matched.
 */
export function applyMlKemInference(
  components: ComponentCryptoStatus[],
  nodePolicies: NodeCryptoPolicy[],
): ComponentCryptoStatus[] {
  if (nodePolicies.length === 0) {
    return components.map((c) => ({
      ...c,
      mlKemAvailable: c.mlKemAvailable || false,
      pqReadiness: c.mlKemAvailable ? c.pqReadiness : 'unknown',
      notes: c.notes
        ? `${c.notes}; no node data — cannot infer ML-KEM`
        : 'no node data — cannot infer ML-KEM',
    }));
  }

  return components.map((c) => {
    // Certificates and routes do not do key exchange themselves;
    // routes terminate at ingress, which is covered separately.
    if (c.component === 'certificate' || c.component === 'route') return c;

    const wanted = COMPONENT_NODE_ROLES[c.component] ?? [];
    const servingNodes =
      wanted.length === 0
        ? nodePolicies // kubelet: every node
        : nodePolicies.filter((n) => n.roles.some((r) => wanted.includes(r)));
    // Fallback when no node carries an expected role (e.g. unlabelled SNO).
    const pool = servingNodes.length > 0 ? servingNodes : nodePolicies;

    const avail = pool.some((n) => n.pqKemStatus === 'yes');
    const someUnknown = !avail && pool.some((n) => n.pqKemStatus === 'unknown');
    const scanMatch = c.mlKemAvailable; // raw scan from useTlsProfiles

    const tls13Offered =
      compareTlsVersions(c.tlsMaxVersion, 'TLS1.3') >= 0 &&
      compareTlsVersions('TLS1.3', c.tlsMinVersion) >= 0;

    const available = avail || scanMatch;
    const enabled = (avail || scanMatch) && tls13Offered;

    let pqReadiness: ReadinessStatus;
    if (enabled) {
      pqReadiness =
        compareTlsVersions(c.tlsMinVersion, 'TLS1.3') >= 0 ? 'ready' : 'partial';
    } else if (available) {
      pqReadiness = 'not-ready'; // capable nodes, but TLS 1.3 not offered
    } else if (someUnknown) {
      pqReadiness = 'unknown';
    } else {
      pqReadiness = 'not-ready';
    }

    const reason =
      pool.find((n) => n.pqKemStatus === 'yes')?.pqKemReason ??
      pool.find((n) => n.pqKemStatus === 'unknown')?.pqKemReason ??
      pool[0]?.pqKemReason ??
      '';

    const notes = [
      c.notes,
      `ML-KEM: ${enabled ? (pqReadiness === 'ready' ? 'enforced (TLS 1.3 minimum)' : 'offered on TLS 1.3 connections') : available ? 'nodes capable but TLS 1.3 not offered' : someUnknown ? 'insufficient node data' : 'nodes not PQ-capable'} (${reason})`,
    ]
      .filter(Boolean)
      .join('; ');

    return { ...c, mlKemAvailable: available, mlKemEnabled: enabled, pqReadiness, notes };
  });
}
