import type {Item} from './api';

// What was typed into a secret's fields and not saved. Drafts are kept by name
// for as long as the page is open, so looking at another secret, or at the log,
// loses nothing.
//
// Each field remembers what was stored when typing began. A field that was
// changed elsewhere since (a revocation, say, by an agent or a sync) is not sent.
// The daemon has the last word, as the list here may be old: it refuses an edit
// that is not based on the current version, and the page reads the list again.
export type Field = 'status' | 'section' | 'note';
export type Draft = Partial<Record<Field, {text: string; base: string}>>;
export type Drafts = Record<string, Draft>;

export const fields: Field[] = ['status', 'section', 'note'];

const stored = (item: Item, f: Field) => item[f] ?? '';

// type returns the draft after the user changed a field to text.
export function type(item: Item, draft: Draft, f: Field, text: string): Draft {
  const {[f]: old, ...rest} = draft;
  if (text === stored(item, f)) {
    return rest;
  }
  // A status changed elsewhere is shown, so typing in it starts from there. Text
  // changed elsewhere is not: see overtaken.
  return {...rest, [f]: {text, base: old && f !== 'status' ? old.base : stored(item, f)}};
}

// changes are the fields to save.
export function changes(item: Item, draft: Draft = {}): Partial<Record<Field, string>> {
  const out: Partial<Record<Field, string>> = {};
  for (const f of fields) {
    const d = draft[f];
    if (d && d.base === stored(item, f) && d.text !== d.base) {
      out[f] = d.text;
    }
  }
  return out;
}

// overtaken are the fields that were typed in and have changed elsewhere since.
// The user chooses which text stays.
export function overtaken(item: Item, draft: Draft): Field[] {
  return fields.filter(f => {
    const d = draft[f];
    return d && f !== 'status' && d.base !== stored(item, f) && d.text !== stored(item, f);
  });
}

// shown is what a field displays. A status that changed elsewhere replaces what
// was typed: it decides whether sec hands the value out.
export function shown(item: Item, draft: Draft, f: Field): string {
  const d = draft[f];
  return d && (f !== 'status' || d.base === stored(item, f)) ? d.text : stored(item, f);
}

// keep makes the user's text the change to save, having seen the other one.
export function keep(item: Item, draft: Draft, f: Field): Draft {
  return draft[f] ? {...draft, [f]: {text: draft[f].text, base: stored(item, f)}} : draft;
}

// drop forgets what was typed into the named fields.
export function drop(draft: Draft, names: Field[]): Draft {
  return Object.fromEntries(Object.entries(draft).filter(([f]) => !names.includes(f as Field)));
}

export function isChanged(item: Item, draft: Draft = {}): boolean {
  return Object.keys(changes(item, draft)).length > 0 || overtaken(item, draft).length > 0;
}
