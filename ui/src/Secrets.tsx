import {useEffect, useMemo, useRef, useState} from 'react';
import {Button} from '@astryxdesign/core/Button';
import {EmptyState} from '@astryxdesign/core/EmptyState';
import {HStack} from '@astryxdesign/core/HStack';
import {Icon} from '@astryxdesign/core/Icon';
import {IconButton} from '@astryxdesign/core/IconButton';
import {Link} from '@astryxdesign/core/Link';
import {SegmentedControl, SegmentedControlItem} from '@astryxdesign/core/SegmentedControl';
import {Selector} from '@astryxdesign/core/Selector';
import {StackItem} from '@astryxdesign/core/Stack';
import {
  Table,
  pixel,
  proportional,
  useTableSortable,
  useTableSortableState,
  type TableColumn,
} from '@astryxdesign/core/Table';
import {Heading, Text} from '@astryxdesign/core/Text';
import {TextInput} from '@astryxdesign/core/TextInput';
import {VisuallyHidden} from '@astryxdesign/core/VisuallyHidden';
import {VStack} from '@astryxdesign/core/VStack';
import {useMediaQuery} from '@astryxdesign/core/hooks';
import {Ago} from './Ago';
import type {Item} from './api';
import {useCopy} from './copy';
import {isChanged, type Draft, type Drafts} from './drafts';
import {listKeyDown, useListKeys} from './keys';
import {Overview, type Task} from './Overview';
import {PasteDialog} from './PasteDialog';
import {SecretPanel} from './SecretPanel';
import {onContentLine, rows as rowPlugin, showSelectedRow, step} from './table';
import {isUnverified, StatusToken, UnsavedToken} from './tokens';
import {capitalize, date} from './words';
import {useIsWide, Workspace} from './Workspace';

type Row = Item & Record<string, unknown>;

const unusedAfter = 90 * 86_400_000;

export type Show = 'all' | 'conflict' | 'unverified' | 'unused' | 'retired';

const matches: Record<Show, (i: Item) => boolean> = {
  all: () => true,
  conflict: i => !!i.conflict,
  unverified: isUnverified,
  unused: i => !i.retired && (!i.last_used || Date.parse(i.last_used) < Date.now() - unusedAfter),
  retired: i => !!i.retired,
};

const bySection = (a: Item, b: Item) =>
  (a.section ?? '').localeCompare(b.section ?? '') || a.name.localeCompare(b.name);

export function Secrets({
  items,
  logStart,
  isLocked,
  host,
  show,
  setShow,
  drafts,
  setDraft,
  reload,
  fail,
}: {
  items: Item[];
  logStart?: string;
  isLocked: boolean;
  host: string;
  show: Show;
  setShow: (show: Show) => void;
  drafts: Drafts;
  setDraft: (name: string, change: (draft: Draft) => Draft) => void;
  reload: () => Promise<void>;
  fail: (err: unknown) => string;
}) {
  const [query, setQuery] = useState('');
  const [selected, setSelected] = useState<string>();
  const [adding, setAdding] = useState(false);
  const search = useRef<HTMLInputElement>(null);
  const isWide = useIsWide();
  const isRoomy = useMediaQuery('(min-width: 1600px)'); // the longest names fit
  const isMedium = useMediaQuery('(min-width: 900px)');
  const hasNotes = useMediaQuery('(min-width: 1040px)');
  const isSmall = useMediaQuery('(max-width: 640px)');
  const copy = useCopy(fail);

  const sections = useMemo(
    () => [...new Set(items.map(i => i.section).filter((s): s is string => !!s))].sort(),
    [items],
  );
  const found = useMemo(() => {
    const words = query.toLowerCase().split(/\s+/).filter(Boolean);
    return items.filter(i => {
      const hay = `${i.name} ${i.section ?? ''} ${i.status ?? ''} ${i.note ?? ''}`.toLowerCase();
      return words.every(w => hay.includes(w));
    });
  }, [items, query]);
  const rows = useMemo(() => found.filter(matches[show]) as Row[], [found, show]);

  const {sortedData, sortConfig} = useTableSortableState<Row>({
    data: rows,
    defaultSort: [{sortKey: 'section', direction: 'ascending'}],
    comparators: {
      section: bySection,
      status: (a, b) => (a.status ?? '').localeCompare(b.status ?? '') || bySection(a, b),
      last_used: (a, b) => (a.last_used ?? '').localeCompare(b.last_used ?? ''),
    },
  });
  const sortable = useTableSortable<Row>({...sortConfig, allowUnsortedState: false});

  // Sorted by section, each section is named once, beside its first secret.
  const isGrouped = sortConfig.sort[0]?.sortKey === 'section';
  const firsts = useMemo(() => {
    const out = new Set<string>();
    sortedData.forEach((r, n) => {
      if (n === 0 || r.section !== sortedData[n - 1]!.section) {
        out.add(r.name);
      }
    });
    return out;
  }, [sortedData]);

  const move = (by: 1 | -1) => {
    const next = step(sortedData, r => r.name === selected, by);
    if (next) {
      setSelected(next.name);
      showSelectedRow();
    }
  };
  useListKeys({move, leave: () => setSelected(undefined), search: () => search.current?.focus()}, isWide);

  const columns: TableColumn<Row>[] = [
    {
      key: 'name',
      header: 'Name',
      width: hasNotes ? pixel(isRoomy ? 316 : 290) : proportional(1),
      sortable: true,
      renderCell: i => (
        <HStack gap={2} vAlign="center">
          <Link
            type="code"
            size="sm"
            color={i.retired ? 'secondary' : 'primary'}
            onClick={() => setSelected(i.name)}
            isStandalone
            maxLines={1}>
            {i.name}
          </Link>
          {isChanged(i, drafts[i.name]) && <UnsavedToken />}
        </HStack>
      ),
    },
    {
      key: 'status',
      header: 'Status',
      width: pixel(124),
      sortable: true,
      renderCell: i => <StatusToken item={i} />,
    },
  ];
  if (isMedium) {
    columns.unshift({
      key: 'section',
      header: 'Section',
      width: pixel(128),
      sortable: true,
      renderCell: i =>
        (!isGrouped || firsts.has(i.name)) && (
          <Text size="sm" weight={isGrouped ? 'medium' : 'normal'} color={isGrouped ? 'primary' : 'secondary'} maxLines={1}>
            {i.section}
          </Text>
        ),
    });
  }
  if (hasNotes) {
    columns.splice(2, 0, {
      key: 'note',
      header: 'Note',
      width: proportional(1),
      renderCell: i => (
        <Text size="sm" color="secondary" maxLines={1}>
          {i.note}
        </Text>
      ),
    });
  }
  if (!isSmall) {
    columns.push({
      key: 'last_used',
      header: 'Last used',
      width: pixel(104),
      sortable: true,
      renderCell: i => i.last_used && <Ago time={i.last_used} />,
    });
  }
  columns.push({
    key: 'copy',
    header: <VisuallyHidden>Copy</VisuallyHidden>,
    width: pixel(72),
    align: 'end',
    renderCell: i => (
      <IconButton
        label={`Copy the value of ${i.name}`}
        tooltip="Copy value"
        variant="ghost"
        size="sm"
        icon={<Icon icon="copy" size="sm" color="secondary" />}
        isDisabled={isLocked || !!i.retired}
        clickAction={() => copy(i.name)}
      />
    ),
  });

  const logged = logStart ? new Date(logStart) : new Date();
  const isLogYoung = logged.getTime() > Date.now() - unusedAfter;
  const unusedSince = isLogYoung ? `since ${date(logged)}` : 'in 90 days';
  const count = (s: Show) => items.filter(matches[s]).length;
  const labels: Record<Show, string> = {
    all: 'All',
    conflict: 'Conflicts',
    unverified: 'Unverified',
    unused: 'Not used',
    retired: 'Retired',
  };
  const choices = (Object.keys(labels) as Show[]).filter(s => s === 'all' || s === show || count(s) > 0);
  const choice = (s: Show) => `${labels[s]} ${found.filter(matches[s]).length}`;
  // The last conflict is settled, the last key verified: back to all of them.
  const isDone = show !== 'all' && count(show) === 0;
  useEffect(() => {
    if (isDone) {
      setShow('all');
    }
  }, [isDone, setShow]);

  const tasks: Task[] = [
    {show: 'conflict' as const, label: 'Conflicts', description: 'Changed on two machines'},
    {show: 'unverified' as const, label: 'Unverified', description: 'Not marked as ACTIVE yet'},
    {show: 'unused' as const, label: 'Not used', description: capitalize(unusedSince)},
  ]
    .map(t => ({...t, count: count(t.show), onClick: () => setShow(t.show)}))
    .filter(t => t.count > 0);

  const current = items.find(i => i.name === selected);
  const open = (name: string) => {
    setSelected(items.some(i => i.name === name) ? name : undefined);
    showSelectedRow();
  };

  return (
    <>
      <Workspace
        label="Secrets"
        detailsLabel={current ? `Details of ${current.name}` : 'Overview'}
        isOpen={!!current}
        onClose={() => setSelected(undefined)}
        header={
          <VStack gap={3}>
            <VisuallyHidden>
              <Heading level={1}>Secrets</Heading>
            </VisuallyHidden>
            <HStack gap={3} vAlign="center">
              <StackItem size="fill">
                <TextInput
                  ref={search}
                  label="Search secrets"
                  isLabelHidden
                  type="search"
                  placeholder="Search names, sections and notes"
                  startIcon="search"
                  value={query}
                  onChange={setQuery}
                  onKeyDown={e => {
                    listKeyDown(move)(e);
                    if (e.key === 'Escape' && !query) {
                      setSelected(undefined);
                    }
                  }}
                  hasClear
                  hasAutoFocus
                  width="100%"
                  autoComplete="off"
                  hasSpellCheck={false}
                />
              </StackItem>
              <Button label={isSmall ? 'Add' : 'Add secret'} variant="primary" isDisabled={isLocked} onClick={() => setAdding(true)} />
            </HStack>
            <HStack gap={3} vAlign="center" wrap="wrap">
              {isSmall ? (
                <Selector
                  label="Show"
                  isLabelHidden
                  size="sm"
                  width="100%"
                  options={choices.map(value => ({value, label: choice(value)}))}
                  value={show}
                  onChange={v => setShow((v ?? 'all') as Show)}
                />
              ) : (
                <SegmentedControl label="Show" size="sm" value={show} onChange={v => setShow(v as Show)}>
                  {choices.map(s => (
                    <SegmentedControlItem key={s} value={s} label={choice(s)} />
                  ))}
                </SegmentedControl>
              )}
              {show === 'unused' && (
                <Text type="supporting" color="secondary">
                  {capitalize(unusedSince)}
                </Text>
              )}
            </HStack>
          </VStack>
        }
        list={
          <Table<Row>
            data={sortedData}
            columns={columns}
            idKey="name"
            density="compact"
            dividers="none"
            textOverflow="truncate"
            hasHover
            plugins={{
              sortable,
              rows: rowPlugin<Row>({
                open: i => setSelected(i.name),
                isSelected: i => i.name === selected,
                startsGroup: i => isGrouped && firsts.has(i.name),
              }),
              contentLine: onContentLine<Row>(),
            }}
            emptyState={
              items.length === 0 ? (
                <EmptyState title="No secrets yet" description="Copy a key, then choose Add secret." />
              ) : (
                <EmptyState
                  title="Nothing matches"
                  description="Try another word, or clear the search."
                  actions={
                    <Button
                      label="Show all"
                      onClick={() => {
                        setQuery('');
                        setShow('all');
                      }}
                    />
                  }
                />
              )
            }
          />
        }
        details={
          current ? (
            <SecretPanel
              key={current.name}
              item={current}
              draft={drafts[current.name] ?? {}}
              setDraft={change => setDraft(current.name, change)}
              logStart={logStart}
              isLocked={isLocked}
              host={host}
              onClose={() => setSelected(undefined)}
              reload={reload}
              fail={fail}
            />
          ) : (
            <Overview total={items.length} sections={sections.length} tasks={tasks} onOpen={open} fail={fail} />
          )
        }
      />
      <PasteDialog
        isOpen={adding}
        onOpenChange={setAdding}
        sections={sections}
        taken={items.map(i => i.name)}
        fail={fail}
        onStored={async name => {
          await reload();
          setSelected(name);
          showSelectedRow();
        }}
      />
    </>
  );
}
