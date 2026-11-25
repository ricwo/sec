// Calls to the `sec ui` server. No call returns a secret's value.

export type Item = {
  name: string;
  status?: string;
  section?: string;
  note?: string;
  conflict?: boolean;
  updated?: string;
  host?: string;
  by?: string;
  last_used?: string;
};

export type Version = {
  id: string;
  time: string;
  host: string;
  by?: string;
  op: string;
  status?: string;
  note?: string;
  section?: string;
  value_fp?: string;
  length?: number;
  parents?: string[];
  head?: boolean;
};

export type Conflict = {name: string; heads: Version[]};

export type Status = {
  running: boolean;
  locked: boolean;
  host: string;
  version: string;
  expires_at?: string;
  conflicts: string[];
  problems: string[];
  remotes: {name: string; last_sync: string}[];
};

export type LogEvent = {
  seq: number;
  time: string;
  op: string;
  key?: string;
  outcome: string;
  detail?: string;
  reason?: string;
  agent?: string;
  verified?: boolean;
  session?: string;
  where?: string;
  branch?: string;
  command?: string;
  process?: string;
};

export type Log = {events: LogEvent[]; more: boolean; agents: string[]};
export type Clip = {chars: number; lines: number; concealed?: boolean; clear_after?: number};
export type SyncResult = {output: string; ok: boolean; conflicts: boolean};

export class ApiError extends Error {
  constructor(
    message: string,
    // ended: this page can do nothing more; sec ui must be started again.
    readonly ended: boolean,
  ) {
    super(message);
  }
}

const storeKey = 'sec-session';
const tokenPattern = /^#[0-9a-f]{64}$/;

let session = '';

async function post<T>(name: string, body: object = {}): Promise<T> {
  let res: Response;
  try {
    res = await fetch('/api/' + name, {
      method: 'POST',
      headers: {'Content-Type': 'application/json', Authorization: 'Bearer ' + session},
      body: JSON.stringify(body),
    });
  } catch {
    throw new ApiError('sec ui has stopped.', true);
  }
  const data = await res.json();
  if (!res.ok) {
    throw new ApiError(data.error, res.status === 401);
  }
  return data as T;
}

// start opens the session: with the link's one-time token, or with the session
// this tab already has (after a reload). The token leaves the address bar first,
// so it is not bookmarked or copied with the address.
export async function start(): Promise<void> {
  const hash = location.hash;
  if (tokenPattern.test(hash)) {
    history.replaceState(null, '', '/');
    session = (await post<{session: string}>('session', {token: hash.slice(1)})).session;
    sessionStorage.setItem(storeKey, session);
    return;
  }
  session = sessionStorage.getItem(storeKey) ?? '';
  if (!session) {
    throw new ApiError('This page works only from the link that sec ui opens.', true);
  }
}

export const api = {
  status: () => post<Status>('status'),
  list: () => post<{items: Item[]; log_start?: string}>('list'),
  history: (name: string) => post<Version[]>('history', {name}),
  edit: (name: string, change: {status?: string; note?: string; section?: string}) =>
    post<{message?: string}>('edit', {name, ...change}),
  remove: (name: string) => post('remove', {name}),
  clipboard: () => post<Clip>('clipboard'),
  copy: (name: string) => post<Clip>('copy', {name}),
  paste: (name: string, chars: number, opts: {replace?: boolean; note?: string; section?: string; status?: string}) =>
    post('paste', {name, chars, ...opts}),
  conflicts: () => post<Conflict[]>('conflicts'),
  resolve: (name: string, keep: string, heads: string[], split: boolean) =>
    post<{message: string}>('resolve', {name, keep, heads, split}),
  log: (q: {pattern?: string; exact?: boolean; agent?: string; since?: string; lookups?: boolean; limit: number}) =>
    post<Log>('log', q),
  sync: () => post<SyncResult>('sync'),
};

export function message(err: unknown): string {
  const text = err instanceof Error ? err.message : String(err);
  return text.charAt(0).toUpperCase() + text.slice(1);
}

// isRetired mirrors the daemon's rule: the first word of the status decides
// whether a value may be handed out.
export function isRetired(status?: string): boolean {
  const first = (status ?? '').toUpperCase().match(/[A-Z]+/)?.[0];
  return first === 'INACTIVE' || first === 'REVOKED' || first === 'EXPIRED';
}
