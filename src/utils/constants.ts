/**
 * Constants for cryptographic algorithm detection.
 */

// ---------------------------------------------------------------------------
// TLS version strings as they appear in OpenShift API objects
// ---------------------------------------------------------------------------

export const TLS_VERSION_MAP: Record<string, string> = {
  'VersionTLS10': 'TLS1.0',
  'VersionTLS11': 'TLS1.1',
  'VersionTLS12': 'TLS1.2',
  'VersionTLS13': 'TLS1.3',
};

// ---------------------------------------------------------------------------
// Named TLS security profiles → minimum TLS version
// ---------------------------------------------------------------------------

export const PROFILE_MIN_TLS: Record<string, string> = {
  Old: 'TLS1.0',
  Intermediate: 'TLS1.2',
  Modern: 'TLS1.3',
};

export const PROFILE_MAX_TLS: Record<string, string> = {
  Old: 'TLS1.3',
  Intermediate: 'TLS1.3',
  Modern: 'TLS1.3',
};

// ---------------------------------------------------------------------------
// Post-quantum algorithm identifiers
// ---------------------------------------------------------------------------

/** OIDs for ML-DSA (FIPS 204) signature algorithms. */
export const ML_DSA_OIDS: Record<string, string> = {
  '2.16.840.1.101.3.4.3.17': 'ML-DSA-44',
  '2.16.840.1.101.3.4.3.18': 'ML-DSA-65',
  '2.16.840.1.101.3.4.3.19': 'ML-DSA-87',
};

/** OIDs for ML-KEM (FIPS 203) key encapsulation. */
export const ML_KEM_OIDS: Record<string, string> = {
  '2.16.840.1.101.3.4.4.1': 'ML-KEM-512',
  '2.16.840.1.101.3.4.4.2': 'ML-KEM-768',
  '2.16.840.1.101.3.4.4.3': 'ML-KEM-1024',
};

/**
 * TLS 1.3 named groups / key-exchange identifiers that use ML-KEM.
 * These are the hybrid key exchange groups defined in draft-ietf-tls-hybrid-design
 * and adopted by browsers and OpenSSL.
 */
export const ML_KEM_KEY_EXCHANGE_GROUPS = [
  'X25519MLKEM768',      // X25519 + ML-KEM-768 hybrid
  'SecP256r1MLKEM768',   // ECDH-P256 + ML-KEM-768 hybrid
  'X25519Kyber768Draft00', // Legacy draft name (Chromium/BoringSSL)
  'mlkem768',
  'mlkem1024',
];

/**
 * Signature algorithm names that indicate ML-DSA in certificate chains.
 */
export const ML_DSA_SIGNATURE_NAMES = [
  'ML-DSA-44',
  'ML-DSA-65',
  'ML-DSA-87',
  'MLDSA44',
  'MLDSA65',
  'MLDSA87',
  // Hybrid composites
  'MLDSA44-Ed25519',
  'MLDSA65-Ed25519',
  'MLDSA87-Ed448',
  'MLDSA44-ECDSA-P256',
  'MLDSA65-ECDSA-P384',
];

/**
 * Classical signature algorithms (for comparison / labeling).
 */
export const CLASSICAL_SIGNATURE_NAMES = [
  'SHA256withRSA',
  'SHA384withRSA',
  'SHA512withRSA',
  'SHA256withECDSA',
  'SHA384withECDSA',
  'SHA512withECDSA',
  'Ed25519',
  'Ed448',
];

// ---------------------------------------------------------------------------
// RHEL / CoreOS crypto policy levels
// ---------------------------------------------------------------------------

/** Known crypto policy levels and whether they enable PQ algorithms. */
export const CRYPTO_POLICY_PQ_SUPPORT: Record<string, boolean> = {
  DEFAULT: false,
  'DEFAULT:+PQ': true,
  LEGACY: false,
  FIPS: false,
  'FIPS:+PQ': true,
  FUTURE: false,
  'FUTURE:+PQ': true,
  'PQ-TRANSITION': true,
};
