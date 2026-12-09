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
 * Resolve the effective min/max TLS versions from a TLS security profile spec.
 */
export function resolveTlsVersions(profile?: {
  type?: string;
  custom?: { minTLSVersion?: string };
}): { minVersion: TlsVersion; maxVersion: TlsVersion } {
  if (!profile?.type) {
    // Default when no profile is set is "Intermediate" in OpenShift
    return {
      minVersion: profileMinVersion('Intermediate'),
      maxVersion: profileMaxVersion('Intermediate'),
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
