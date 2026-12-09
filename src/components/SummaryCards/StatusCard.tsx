/**
 * Reusable status card for a single crypto dimension.
 *
 * Shows a traffic-light icon, a title, a count ("N of M"), and a summary line.
 */

import React from 'react';
import {
  Card,
  CardBody,
  CardTitle,
  Flex,
  FlexItem,
  Icon,
} from '@patternfly/react-core';
import {
  CheckCircleIcon,
  ExclamationTriangleIcon,
  TimesCircleIcon,
  QuestionCircleIcon,
} from '@patternfly/react-icons';
import type { ReadinessStatus } from '@/models/types';

interface StatusCardProps {
  title: string;
  status: ReadinessStatus;
  /** e.g. "3 of 4 components" */
  count: string;
  /** One-line summary. */
  summary: string;
}

const STATUS_CONFIG: Record<
  ReadinessStatus,
  { icon: React.ComponentType; color: string; label: string }
> = {
  ready: {
    icon: CheckCircleIcon,
    color: 'var(--pf-t--global--color--status--success--default)',
    label: 'Ready',
  },
  partial: {
    icon: ExclamationTriangleIcon,
    color: 'var(--pf-t--global--color--status--warning--default)',
    label: 'Partial',
  },
  'not-ready': {
    icon: TimesCircleIcon,
    color: 'var(--pf-t--global--color--status--danger--default)',
    label: 'Not Ready',
  },
  unknown: {
    icon: QuestionCircleIcon,
    color: 'var(--pf-t--global--color--status--info--default)',
    label: 'Unknown',
  },
};

export const StatusCard: React.FC<StatusCardProps> = ({
  title,
  status,
  count,
  summary,
}) => {
  const config = STATUS_CONFIG[status];
  const StatusIcon = config.icon;

  return (
    <Card isCompact>
      <CardTitle>{title}</CardTitle>
      <CardBody>
        <Flex alignItems={{ default: 'alignItemsCenter' }} gap={{ default: 'gapMd' }}>
          <FlexItem>
            <Icon size="lg" status={
              status === 'ready' ? 'success' :
              status === 'partial' ? 'warning' :
              status === 'not-ready' ? 'danger' :
              'info'
            }>
              <StatusIcon />
            </Icon>
          </FlexItem>
          <FlexItem>
            <div>
              <strong>{config.label}</strong>
            </div>
            <div style={{ fontSize: 'var(--pf-t--global--font--size--sm)' }}>
              {count}
            </div>
            <div
              style={{
                fontSize: 'var(--pf-t--global--font--size--sm)',
                color: 'var(--pf-t--global--color--200)',
              }}
            >
              {summary}
            </div>
          </FlexItem>
        </Flex>
      </CardBody>
    </Card>
  );
};
