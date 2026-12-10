/**
 * PostureBanner — the honest one-line rollup replacing the three
 * traffic-light cards (the winning mockup's core framing).
 *
 * "Partially quantum-safe" separates what hybrid ML-KEM already protects
 * (data in transit, riding any TLS 1.3 connection via node OpenSSL 3.5)
 * from what it does not (certificate authentication, still classical).
 */

import React from 'react';
import { Alert } from '@patternfly/react-core';
import type { PostureSummary } from '@/utils/posture';
import { EDIT_TLS_PROFILE_HREF } from '@/utils/recommendations';

export const PostureBanner: React.FC<{ summary: PostureSummary }> = ({
  summary,
}) => (
  <Alert variant={summary.variant} title={summary.title} isInline>
    <p>{summary.keyExchangeSentence}</p>
    <p>{summary.signatureSentence}</p>
    {summary.configuredView && (
      <p
        style={{
          fontSize: 'var(--pf-t--global--font--size--xs)',
          color: 'var(--pf-t--global--color--200)',
        }}
      >
        Configured view — live handshake counts appear after the first
        liveness scan.
      </p>
    )}
    <p style={{ marginTop: 'var(--pf-t--global--spacer--xs)' }}>
      <a href={EDIT_TLS_PROFILE_HREF}>Edit TLS profiles</a>
    </p>
  </Alert>
);
