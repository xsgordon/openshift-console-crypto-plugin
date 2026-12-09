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
 */

import type { CertificateInfo } from '@/models/types';
import { isMlDsaSignature, isMlKemKey } from './pqDetection';

/** Maximum number of PEM certificate blocks to parse per secret. */
const MAX_PEM_BLOCKS = 20;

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

      const signatureAlgorithm = cert.signatureAlgorithm?.name ?? 'Unknown';
      const signatureAlgorithmOid =
        (cert.signatureAlgorithm as { algorithm?: string })?.algorithm ?? '';
      const publicKeyAlgorithm =
        cert.publicKey?.algorithm?.name ?? 'Unknown';

      certs.push({
        secretRef,
        subject: cert.subject ?? 'Unknown',
        issuer: cert.issuer ?? 'Unknown',
        signatureAlgorithm,
        signatureAlgorithmOid,
        publicKeyAlgorithm,
        keySize: extractKeySize(cert),
        notBefore: cert.notBefore.toISOString(),
        notAfter: cert.notAfter.toISOString(),
        isPqSignature: isMlDsaSignature(signatureAlgorithm, signatureAlgorithmOid),
        isPqKeyAlgorithm: isMlKemKey(publicKeyAlgorithm),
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
 * Best-effort extraction of key size from a parsed certificate.
 */
function extractKeySize(cert: { publicKey?: { algorithm?: { namedCurve?: string; modulusLength?: number } } }): number | undefined {
  const algo = cert.publicKey?.algorithm;
  if (!algo) return undefined;

  // RSA: modulusLength is directly available
  if ('modulusLength' in algo && typeof algo.modulusLength === 'number') {
    return algo.modulusLength;
  }

  // ECDSA: map named curve to key size
  if ('namedCurve' in algo && typeof algo.namedCurve === 'string') {
    const curveSize: Record<string, number> = {
      'P-256': 256,
      'P-384': 384,
      'P-521': 521,
    };
    return curveSize[algo.namedCurve];
  }

  return undefined;
}
