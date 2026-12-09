/**
 * Utilities for interpreting OpenShift TLS security profiles.
 */

import type { TlsProfileType, TlsVersion } from '@/models/types';
import { PROFILE_MIN_TLS, PROFILE_MAX_TLS, TLS_VERSION_MAP } from './constants';

/**
 * Map an OpenShift VersionTLS string (e.g. "VersionTLS12") to our TlsVersion type.
 */
export function parseTlsVersion(raw: string | undefined): TlsVersion {
  if (!raw) return 'Unknown';
  return (TLS_VERSION_MAP[raw] as TlsVersion) ?? 'Unknown';
}

/**
 * Given a named profile type, return the effective minimum TLS version.
 */
export function profileMinVersion(profileType: TlsProfileType): TlsVersion {
  const v = PROFILE_MIN_TLS[profileType];
  return (v as TlsVersion) ?? 'Unknown';
}

/**
 * Given a named profile type, return the effective maximum TLS version.
 */
export function profileMaxVersion(profileType: TlsProfileType): TlsVersion {
  const v = PROFILE_MAX_TLS[profileType];
  return (v as TlsVersion) ?? 'Unknown';
}

/**
 * Parse the OCP major from a ClusterVersion status string (e.g. "5.0.3").
 * Returns 0 when unknown.
 */
export function parseOcpMajor(version: string | undefined): number {
  const match = version?.match(/^(\d+)\./);
  return match ? parseInt(match[1], 10) : 0;
}

/**
 * Platform default TLS profile when spec.tlsSecurityProfile is unset.
 *
 * OpenShift 5.0 moved the platform default to Modern (TLS 1.3 minimum) —
 * validated live on 5.0.3: the router's haproxy config shows
 * `ssl-min-ver TLSv1.3` with an unset profile, and the API server, etcd,
 * and kubelet listeners all reject TLS 1.2. OpenShift 4.x defaulted to
 * Intermediate (TLS 1.2 minimum).
 */
export function defaultTlsProfileForOcp(ocpMajor: number): TlsProfileType {
  return ocpMajor >= 5 ? 'Modern' : 'Intermediate';
}

/**
 * Resolve the effective min/max TLS versions from a TLS security profile spec.
 *
 * `defaultProfile` is the platform default for this cluster's OCP version,
 * used when the spec does not set a profile (see defaultTlsProfileForOcp).
 */
export function resolveTlsVersions(
  profile?: {
    type?: string;
    custom?: { minTLSVersion?: string };
  },
  defaultProfile: TlsProfileType = 'Intermediate',
): { minVersion: TlsVersion; maxVersion: TlsVersion } {
  if (!profile?.type) {
    return {
      minVersion: profileMinVersion(defaultProfile),
      maxVersion: profileMaxVersion(defaultProfile),
    };
  }

  const profileType = profile.type as TlsProfileType;

  if (profileType === 'Custom' && profile.custom) {
    return {
      minVersion: parseTlsVersion(profile.custom.minTLSVersion),
      maxVersion: 'TLS1.3', // OpenShift doesn't cap max in custom profiles
    };
  }

  return {
    minVersion: profileMinVersion(profileType),
    maxVersion: profileMaxVersion(profileType),
  };
}

/**
 * Compare two TLS versions. Returns:
 *  - negative if a < b
 *  - 0 if a === b
 *  - positive if a > b
 */
export function compareTlsVersions(a: TlsVersion, b: TlsVersion): number {
  const order: Record<TlsVersion, number> = {
    Unknown: -1,
    'TLS1.0': 0,
    'TLS1.1': 1,
    'TLS1.2': 2,
    'TLS1.3': 3,
  };
  return order[a] - order[b];
}
