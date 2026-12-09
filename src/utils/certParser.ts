/**
 * Client-side X.509 certificate parsing.
 *
 * Extracts signature algorithm, public key type, key size, subject, issuer,
 * and validity period from PEM-encoded certificates found in Kubernetes
 * TLS secrets.
 */

import type { CertificateInfo } from '@/models/types';
import { isMlDsaSignature, isMlKemKey } from './pqDetection';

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

  const pem = atob(base64Pem);
  const certs: CertificateInfo[] = [];

  // Split PEM bundle into individual certificates
  const pemBlocks = pem.match(
    /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g,
  );

  if (!pemBlocks) return certs;

  for (const block of pemBlocks) {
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
