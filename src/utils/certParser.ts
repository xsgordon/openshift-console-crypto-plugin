/**
 * Client-side X.509 certificate parsing.
 *
 * Extracts signature algorithm, public key type, key size, subject, issuer,
 * and validity period from PEM-encoded certificates found in Kubernetes
 * TLS secrets.
 *
 * Security notes:
 * - Only tls.crt (the public certificate chain) is passed here — never tls.key.
 * - PEM block count is capped to prevent DoS from abnormally large bundles.
 * - All parsing is wrapped in try/catch to degrade gracefully on malformed input.
 *
 * OID note (validated empirically against OpenSSL 3.5-generated certs):
 * @peculiar/x509 does not know FIPS 203/204 algorithm OIDs (ML-KEM / ML-DSA).
 * When it encounters an unrecognized OID, it returns the raw OID dotted string
 * in `algorithm.name` (e.g. "2.16.840.1.101.3.4.3.18" for ML-DSA-65).
 * Known algorithms get WebCrypto-style names ("ECDSA", "RSASSA-PKCS1-v1_5").
 * We therefore map OIDs to friendly names ourselves and treat `name` as a
 * potential OID for post-quantum detection.
 */

import type { CertificateInfo } from '@/models/types';
import { isMlDsaSignature, isMlKemKey } from './pqDetection';
import { ML_DSA_OIDS, ML_KEM_OIDS } from './constants';

/** Maximum number of PEM certificate blocks to parse per secret. */
const MAX_PEM_BLOCKS = 20;

/** Matches a dotted OID string like "2.16.840.1.101.3.4.3.18". */
const OID_PATTERN = /^\d+(\.\d+)+$/;

function isOid(value: string): value is string {
  return OID_PATTERN.test(value);
}

/** Map an algorithm name (which may be a raw OID) to a friendly label. */
function friendlyAlgorithmName(name: string): string {
  if (isOid(name)) {
    return ML_DSA_OIDS[name] ?? ML_KEM_OIDS[name] ?? name;
  }
  return name;
}

/**
 * Decode a base64-encoded PEM certificate bundle and return metadata
 * for each certificate in the chain.
 *
 * Uses the @peculiar/x509 library for ASN.1 parsing.
 */
export async function parseCertificateBundle(
  base64Pem: string,
  secretRef: { namespace: string; name: string },
): Promise<CertificateInfo[]> {
  // Dynamically import to allow code-splitting
  const { X509Certificate } = await import('@peculiar/x509');

  let pem: string;
  try {
    pem = atob(base64Pem);
  } catch (e) {
    console.warn(
      `[crypto-dashboard] Invalid base64 in ${secretRef.namespace}/${secretRef.name}:`,
      e,
    );
    return [];
  }

  const certs: CertificateInfo[] = [];

  // Split PEM bundle into individual certificates
  const pemBlocks = pem.match(
    /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g,
  );

  if (!pemBlocks) return certs;

  // Cap the number of blocks to prevent DoS from crafted secrets
  const blocksToProcess = pemBlocks.slice(0, MAX_PEM_BLOCKS);
  if (pemBlocks.length > MAX_PEM_BLOCKS) {
    console.warn(
      `[crypto-dashboard] ${secretRef.namespace}/${secretRef.name} contains ${pemBlocks.length} ` +
        `certs; only parsing the first ${MAX_PEM_BLOCKS}`,
    );
  }

  for (const block of blocksToProcess) {
    try {
      const cert = new X509Certificate(block);

      // `name` is a WebCrypto-style name for known algorithms, or the raw
      // OID dotted string for algorithms the library doesn't recognize
      // (ML-DSA, ML-KEM as of @peculiar/x509 1.12).
      const sigAlgName = cert.signatureAlgorithm?.name ?? 'Unknown';
      const pubAlgName = cert.publicKey?.algorithm?.name ?? 'Unknown';

      // If the signature algorithm name is an OID, it is authoritative for
      // detection; otherwise we only have the friendly name.
      const signatureAlgorithmOid = isOid(sigAlgName) ? sigAlgName : '';

      certs.push({
        secretRef,
        subject: cert.subject ?? 'Unknown',
        issuer: cert.issuer ?? 'Unknown',
        signatureAlgorithm: friendlyAlgorithmName(sigAlgName),
        signatureAlgorithmOid,
        publicKeyAlgorithm: friendlyAlgorithmName(pubAlgName),
        keySize: extractKeySize(cert.publicKey?.algorithm),
        notBefore: cert.notBefore.toISOString(),
        notAfter: cert.notAfter.toISOString(),
        isPqSignature: isMlDsaSignature(
          friendlyAlgorithmName(sigAlgName),
          signatureAlgorithmOid,
        ),
        isPqKeyAlgorithm: isMlKemKey(friendlyAlgorithmName(pubAlgName)),
      });
    } catch (e) {
      // Skip unparseable certificates but don't crash
      console.warn(
        `[crypto-dashboard] Failed to parse certificate from ${secretRef.namespace}/${secretRef.name}:`,
        e,
      );
    }
  }

  return certs;
}

/**
 * Best-effort extraction of key size from a parsed public key algorithm.
 *
 * The algorithm object's runtime shape depends on the key type:
 *  - RSA:    { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, ... }
 *  - ECDSA:  { name: 'ECDSA', namedCurve: 'P-256' }
 *  - ML-DSA: { name: '<raw OID>' } — no size metadata; the OID itself
 *            encodes the parameter set (44/65/87), which is shown in
 *            publicKeyAlgorithm instead.
 */
function extractKeySize(algorithm: unknown): number | undefined {
  if (!algorithm || typeof algorithm !== 'object') return undefined;

  const algo = algorithm as {
    modulusLength?: unknown;
    namedCurve?: unknown;
  };

  if (typeof algo.modulusLength === 'number') {
    return algo.modulusLength;
  }

  if (typeof algo.namedCurve === 'string') {
    const curveSize: Record<string, number> = {
      'P-256': 256,
      'P-384': 384,
      'P-521': 521,
      'secp256r1': 256,
      'secp384r1': 384,
      'secp521r1': 521,
    };
    return curveSize[algo.namedCurve];
  }

  return undefined;
}
