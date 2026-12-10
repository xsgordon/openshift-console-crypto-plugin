/**
 * Recommendations — the mockup's actionable list: findings surfaced as
 * action items with their remediation. Derived by the pure
 * deriveRecommendations(); severity drives the visual weight, and the
 * "Edit TLS profile" phrase in a body is rendered as a deep link to the
 * APIServer CR YAML.
 */

import React from 'react';
import { List, ListItem } from '@patternfly/react-core';
import type { Recommendation } from '@/utils/recommendations';
import { EDIT_TLS_PROFILE_HREF } from '@/utils/recommendations';
import { DataSourceTag } from '../DataSourceTag';

/** Split a body on the deep-link phrase and render it as an anchor. */
function bodyWithLink(body: string): React.ReactNode {
  const phrase = 'Edit TLS profile';
  const idx = body.indexOf(phrase);
  if (idx === -1) return body;
  return (
    <>
      {body.slice(0, idx)}
      <a href={EDIT_TLS_PROFILE_HREF}>{phrase}</a>
      {body.slice(idx + phrase.length)}
    </>
  );
}

export const Recommendations: React.FC<{ items: Recommendation[] }> = ({
  items,
}) => (
  <>
    <div style={{ marginBottom: 'var(--pf-t--global--spacer--sm)' }}>
      <DataSourceTag kind="available-today" />
    </div>
    {items.length === 0 ? (
      <p>No outstanding recommendations. Findings appear here as the scan
        and inventory surface them.</p>
    ) : (
      <List>
        {items.map((rec) => (
          <ListItem key={rec.title}>
            <strong>{rec.title}</strong>
            <div
              style={{
                fontSize: 'var(--pf-t--global--font--size--sm)',
                color: 'var(--pf-t--global--color--200)',
              }}
            >
              {bodyWithLink(rec.body)}
            </div>
          </ListItem>
        ))}
      </List>
    )}
  </>
);
