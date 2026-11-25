import type {Item} from './api';

// What was typed into a secret's fields and not saved. Drafts are kept by name
// for as long as the page is open, so looking at another secret, or at the log,
// loses nothing.
export type Draft = {status?: string; section?: string; note?: string};
export type Drafts = Record<string, Draft>;

// changes are the fields of a draft that differ from what is stored. Only these
// are sent: the list may be older than a change made elsewhere, such as a
// revocation, and saving a note must not undo that.
export function changes(item: Item, draft: Draft = {}): Draft {
  const out: Draft = {};
  for (const k of ['status', 'section', 'note'] as const) {
    if (draft[k] !== undefined && draft[k] !== (item[k] ?? '')) {
      out[k] = draft[k];
    }
  }
  return out;
}

export function isChanged(item: Item, draft?: Draft): boolean {
  return Object.keys(changes(item, draft)).length > 0;
}
