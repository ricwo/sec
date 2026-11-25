import type {TablePlugin} from '@astryxdesign/core/Table';
import {hasInteractiveAncestor} from '@astryxdesign/core/hooks';

// Table cells have a smaller inset than the page's headers. This puts the first
// and last column on the same line as the text above the table.
export function onContentLine<T extends Record<string, unknown>>(): TablePlugin<T> {
  const edge = (index: number, count: number) => ({
    ...(index === 0 && {paddingInlineStart: 'var(--spacing-4)'}),
    ...(index === count - 1 && {paddingInlineEnd: 'var(--spacing-4)'}),
  });
  return {
    rowModel: 'flat',
    transformHeaderCell: (props, _column, index, columns) => ({
      ...props,
      htmlProps: {...props.htmlProps, style: {...props.htmlProps?.style, ...edge(index, columns.length)}},
    }),
    transformBodyCell: (props, _column, _item, index, columns) => ({
      ...props,
      htmlProps: {...props.htmlProps, style: {...props.htmlProps?.style, ...edge(index, columns.length)}},
    }),
  };
}

// Opens a row wherever it is clicked. The link in its main cell is the way in
// for a keyboard.
export function openOnClick<T extends Record<string, unknown>>(
  open: (item: T) => void,
  isSelected: (item: T) => boolean = () => false,
): TablePlugin<T> {
  return {
    rowModel: 'flat',
    transformBodyRow: (props, item) => ({
      ...props,
      htmlProps: {
        ...props.htmlProps,
        style: {
          ...props.htmlProps?.style,
          cursor: 'pointer',
          ...(isSelected(item) && {background: 'var(--color-background-body)'}),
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
