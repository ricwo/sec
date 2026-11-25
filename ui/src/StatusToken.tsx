import {StatusDot} from '@astryxdesign/core/StatusDot';
import {Token} from '@astryxdesign/core/Token';
import type {Item} from './api';

// Secrets that work are the normal case and stay quiet; the rest stand out.
export function isActive(item: Item): boolean {
  return /^\W*ACTIVE\b/.test(item.status ?? '');
}

// isUnverified: nobody has said yet whether it works.
export function isUnverified(item: Item): boolean {
  return !item.retired && !isActive(item) && !item.status?.startsWith('(');
}

export function StatusToken({item}: {item: Item}) {
  const status = item.status ?? '';
  if (item.conflict) {
    return <Token size="sm" color="yellow" label="Conflict" />;
  }
  if (isActive(item)) {
    return <StatusDot variant="success" label={status} tooltip={status} />;
  }
  if (item.retired) {
    return <Token size="sm" color={/^\W*REVOKED/.test(status) ? 'red' : 'default'} label={status} />;
  }
  return <Token size="sm" color={status === 'ADDED' ? 'blue' : 'gray'} label={status || 'None'} />;
}
