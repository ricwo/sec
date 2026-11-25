import {useEffect, useRef} from 'react';

// Where keys belong to what has the focus.
const taken = 'input, textarea, select, [contenteditable="true"], [role="menu"], [role="listbox"], [role="radiogroup"]';

// useListKeys handles the keys that work anywhere on a view: the arrows and
// Escape, and Cmd/Ctrl-K. Nothing happens behind an open dialog.
export function useListKeys(keys: {move: (by: 1 | -1) => void; leave?: () => void; search: () => void}, isWide: boolean) {
  const latest = useRef({keys, isWide});
  latest.current = {keys, isWide};
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const {keys, isWide} = latest.current;
      if (e.defaultPrevented || e.isComposing || document.querySelector('dialog[open]')) {
        return;
      }
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        keys.search();
        return;
      }
      if (!isWide || e.metaKey || e.ctrlKey || e.altKey || (e.target instanceof Element && e.target.closest(taken))) {
        return;
      }
      if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
        e.preventDefault();
        keys.move(e.key === 'ArrowDown' ? 1 : -1);
      } else if (e.key === 'Escape') {
        keys.leave?.();
      }
    };
    addEventListener('keydown', onKey);
    return () => removeEventListener('keydown', onKey);
  }, []);
}

// listKeyDown lets the arrows move through a list from its search field.
export function listKeyDown(move: (by: 1 | -1) => void) {
  return (e: React.KeyboardEvent) => {
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault();
      move(e.key === 'ArrowDown' ? 1 : -1);
    }
  };
}
