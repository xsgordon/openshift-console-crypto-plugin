/**
 * Data-provenance tag — the winning mockup's "Show data sources" layer.
 *
 * Every panel of the dashboard carries one of a four-entry palette
 * declaring HOW its payloads are known. The palette doubles as the
 * implementation-phase map (see the RFE): observed live today, derived
 * from cluster data, needing a new API, or belonging to a future ACS
 * integration.
 */

import React from 'react';
import { Label } from '@patternfly/react-core';

export type DataSourceKind =
  | 'available-today'
  | 'derivable'
  | 'needs-new-api'
  | 'future-acs';

export const DATA_SOURCE_PALETTE: Record<
  DataSourceKind,
  { text: string; color: 'green' | 'blue' | 'orange' | 'grey' }
> = {
  'available-today': { text: 'Available today', color: 'green' },
  derivable: { text: 'Derivable', color: 'blue' },
  'needs-new-api': { text: 'Needs new API', color: 'orange' },
  'future-acs': { text: 'Future: ACS', color: 'grey' },
};

export const DATA_SOURCE_LEGEND =
  'Data sources: green = observed live · blue = derived from cluster data · orange = needs new API · grey = future ACS integration';

export const DataSourceTag: React.FC<{ kind: DataSourceKind }> = ({ kind }) => {
  const entry = DATA_SOURCE_PALETTE[kind];
  return (
    <Label color={entry.color} isCompact>
      {entry.text}
    </Label>
  );
};
