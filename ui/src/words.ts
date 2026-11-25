// Wording shared by the views.

import type {LogEvent} from './api';

const ops: Record<string, string> = {
  get: 'read',
  run: 'used in a command',
  env: 'exported',
  add: 'added',
  replace: 'replaced',
  edit: 'edited',
  rm: 'deleted',
  ls: 'listed',
  history: 'looked at the history',
  conflicts: 'looked at conflicts',
  resolve: 'settled a conflict',
  import: 'imported',
  match: 'searched the log for a value',
  unlock: 'unlocked',
  lock: 'locked',
  shutdown: 'stopped the daemon',
};

export function opLabel(e: LogEvent): string {
  if (e.reason === 'copied in sec ui') {
    return 'copied';
  }
  return ops[e.op] ?? e.op;
}

export function whoLabel(e: LogEvent): string {
  if (e.agent) {
    return e.agent + (e.session ? ' ' + e.session.slice(0, 8) : '') + (e.verified ? '' : '?');
  }
  return e.reason?.endsWith('sec ui') ? 'sec ui' : 'You or a script';
}

export function capitalize(text: string): string {
  return text.charAt(0).toUpperCase() + text.slice(1);
}

export function date(d: Date): string {
  return d.toLocaleDateString(undefined, {day: 'numeric', month: 'short', year: 'numeric'});
}

// dayLabel names a day in a list of days.
export function dayLabel(time: string): string {
  const d = new Date(time);
  const days = Math.round((new Date().setHours(0, 0, 0, 0) - new Date(time).setHours(0, 0, 0, 0)) / 86_400_000);
  if (days < 2) {
    return days <= 0 ? 'Today' : 'Yesterday';
  }
  return d.getFullYear() === new Date().getFullYear()
    ? d.toLocaleDateString(undefined, {weekday: 'short', day: 'numeric', month: 'short'})
    : date(d);
}
