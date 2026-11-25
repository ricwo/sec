import type {TablePlugin} from '@astryxdesign/core/Table';
import {hasInteractiveAncestor} from '@astryxdesign/core/hooks';

// Table cells have a smaller inset than the header above the table. This puts
// the first and last column on its line, and sets quiet column headings.
export function onContentLine<T extends Record<string, unknown>>(): TablePlugin<T> {
  const edge = (index: number, count: number) => ({
    ...(index === 0 && {paddingInlineStart: 'var(--spacing-3)'}),
    ...(index === count - 1 && {paddingInlineEnd: 'var(--spacing-3)'}),
  });
  return {
    rowModel: 'flat',
    transformHeaderCell: (props, _column, index, columns) => ({
      ...props,
      htmlProps: {
        ...props.htmlProps,
        style: {
          ...props.htmlProps?.style,
          ...edge(index, columns.length),
          position: 'sticky',
          insetBlockStart: 0,
          zIndex: 1,
          background: 'var(--color-background-card)',
          // Its own line, as the border scrolls away with the rows.
          borderBlockEnd: 'none',
          boxShadow: 'inset 0 -1px 0 var(--color-border)',
          fontSize: 'var(--font-size-xs)',
          fontWeight: 'var(--font-weight-medium)',
        },
      },
    }),
    transformBodyCell: (props, column, _item, index, columns) => ({
      ...props,
      htmlProps: {
        ...props.htmlProps,
        style: {
          ...props.htmlProps?.style,
          ...edge(index, columns.length),
          // A button must not make its row taller than the others.
          ...(column.key === 'copy' && {paddingBlock: 0}),
        },
      },
    }),
  };
}

// Rows open wherever they are clicked (the link in the main cell is the way in
// for a keyboard). Lines are drawn between groups only.
export function rows<T extends Record<string, unknown>>({
  open,
  isSelected,
  startsGroup,
}: {
  open: (item: T) => void;
  isSelected: (item: T) => boolean;
  startsGroup: (item: T) => boolean;
}): TablePlugin<T> {
  return {
    rowModel: 'flat',
    transformBodyRow: (props, item, index) => ({
      ...props,
      htmlProps: {
        ...props.htmlProps,
        'aria-selected': isSelected(item),
        style: {
          ...props.htmlProps?.style,
          cursor: 'pointer',
          ...(isSelected(item) && {background: 'var(--color-background-body)'}),
          ...(index > 0 && startsGroup(item) && {boxShadow: 'inset 0 1px 0 var(--color-border-gray)'}),
        },
        onClick: e => {
          if (!hasInteractiveAncestor(e.target as Element, e.currentTarget)) {
            open(item);
          }
        },
      },
    }),
  };
}

// Moves a selection through items with the arrow keys and shows it.
export function step<T>(items: T[], isSelected: (item: T) => boolean, by: 1 | -1): T | undefined {
  const at = items.findIndex(isSelected);
  if (at < 0) {
    return by === 1 ? items[0] : items.at(-1);
  }
  return items[Math.min(items.length - 1, Math.max(0, at + by))];
}

export function showSelectedRow() {
  requestAnimationFrame(() => document.querySelector('tr[aria-selected="true"]')?.scrollIntoView({block: 'nearest'}));
}
