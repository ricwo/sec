import {Token} from '@astryxdesign/core/Token';
import type {Item} from './api';

// Every tag on the page has one shape, and its color one meaning.
const good = 'green';
const unverified = 'blue';
const attention = 'yellow';
const refused = 'red';
const off = 'gray';

const firstWord = (status?: string) => (status ?? '').match(/[A-Za-z]+/)?.[0]?.toUpperCase() ?? '';
const isGood = (item: Item) => ['ACTIVE', 'PUBLIC'].includes(firstWord(item.status));

// What sec shows in place of a status it cannot read.
const isHidden = (item: Item) => !!item.status?.startsWith('(');

// isUnverified: in use, but nobody has said whether it works.
export function isUnverified(item: Item): boolean {
  return !item.retired && !isGood(item) && !isHidden(item);
}

export function StatusToken({item}: {item: Item}) {
  const status = item.status || 'NONE';
  if (item.conflict) {
    return <Token size="sm" color={attention} label="CONFLICT" />;
  }
  if (isHidden(item)) {
    return <Token size="sm" color={off} label={firstWord(status)} />;
  }
  if (item.retired) {
    return <Token size="sm" color={firstWord(status) === 'REVOKED' ? refused : off} label={status} />;
  }
  return <Token size="sm" color={isGood(item) ? good : unverified} label={status} />;
}

const outcomes = {
  ok: {label: 'OK', color: good},
  denied: {label: 'Denied', color: refused},
  error: {label: 'Error', color: refused},
  locked: {label: 'Locked', color: attention},
  not_found: {label: 'Not found', color: attention},
} as const;

export function OutcomeToken({value}: {value: string}) {
  const o = outcomes[value as keyof typeof outcomes] ?? {label: value, color: attention};
  return <Token size="sm" color={o.color} label={o.label} />;
}

export function UnsavedToken() {
  return <Token size="sm" color={attention} label="Unsaved" />;
}

export function CurrentToken() {
  return <Token size="sm" color={good} label="Current" />;
}
