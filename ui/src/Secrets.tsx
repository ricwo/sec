import {useMemo, useRef, useState} from 'react';
import {Button} from '@astryxdesign/core/Button';
import {Drawer} from '@astryxdesign/core/Drawer';
import {EmptyState} from '@astryxdesign/core/EmptyState';
import {HStack} from '@astryxdesign/core/HStack';
import {Icon} from '@astryxdesign/core/Icon';
import {IconButton} from '@astryxdesign/core/IconButton';
import {Layout, LayoutContent, LayoutHeader, LayoutPanel} from '@astryxdesign/core/Layout';
import {Link} from '@astryxdesign/core/Link';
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
import {Timestamp} from '@astryxdesign/core/Timestamp';
import {Token} from '@astryxdesign/core/Token';
import {VStack} from '@astryxdesign/core/VStack';
import {useHotkeys, useMediaQuery} from '@astryxdesign/core/hooks';
import {type Item} from './api';
import {useCopy} from './copy';
import {PasteDialog} from './PasteDialog';
import {SecretPanel} from './SecretPanel';
import {onContentLine, openOnClick} from './table';

type Row = Item & Record<string, unknown>;

const day = 86_400_000;
const unusedAfter = 90 * day;

type Show = 'all' | 'active' | 'retired' | 'unused' | 'conflict';

function StatusToken({item}: {item: Item}) {
  if (item.conflict) {
    return <Token size="sm" color="yellow" label="Conflict" />;
  }
  const isUnknown = !item.status || item.status.startsWith('(');
  const color = isUnknown || item.retired ? 'gray' : item.status === 'ADDED' ? 'blue' : 'green';
  return <Token size="sm" color={color} label={item.status || 'None'} />;
}

export function Secrets({
  items,
  logStart,
  isLocked,
  reload,
  fail,
}: {
  items: Item[];
  logStart?: string;
  isLocked: boolean;
  reload: () => Promise<void>;
  fail: (err: unknown) => string;
}) {
  const [query, setQuery] = useState('');
  const [show, setShow] = useState<Show>('all');
  const [section, setSection] = useState<string | null>(null);
  const [selected, setSelected] = useState<string>();
  const [adding, setAdding] = useState(false);
  const search = useRef<HTMLInputElement>(null);
  // Wide: table and panel side by side. Narrow: the panel slides over the table.
  const isNarrow = useMediaQuery('(max-width: 1024px)');
  const isSmall = useMediaQuery('(max-width: 640px)');
  const copy = useCopy(fail);

  useHotkeys([
    {keys: 'mod+k', onPress: () => search.current?.focus(), allowInInputs: true},
    {keys: 'escape', onPress: () => setSelected(undefined), isDisabled: adding || isNarrow},
  ]);

  const sections = useMemo(
    () => [...new Set(items.map(i => i.section).filter((s): s is string => !!s))].sort(),
    [items],
  );
  // The log may be younger than 90 days; then it says less, and the page says so.
  const logged = logStart ? Date.parse(logStart) : Date.now();
  const isLogYoung = logged > Date.now() - unusedAfter;
  const since = new Date(logged).toLocaleDateString();
  const shows: Record<Show, string> = {
    all: 'All secrets',
    active: 'In use',
    retired: 'Retired',
    unused: isLogYoung ? `Not used since ${since}` : 'Not used in 90 days',
    conflict: 'In conflict',
  };
  const rows = useMemo(() => {
    const words = query.toLowerCase().split(/\s+/).filter(Boolean);
    return items.filter(i => {
      const hay = `${i.name} ${i.section ?? ''} ${i.status ?? ''} ${i.note ?? ''}`.toLowerCase();
      if (!words.every(w => hay.includes(w)) || (section && i.section !== section)) {
        return false;
      }
      switch (show) {
        case 'active':
          return !i.retired;
        case 'retired':
          return !!i.retired;
        case 'unused':
          return !i.retired && (!i.last_used || Date.parse(i.last_used) < Date.now() - unusedAfter);
        case 'conflict':
          return !!i.conflict;
      }
      return true;
    }) as Row[];
  }, [items, query, show, section]);

  const {sortedData, sortConfig} = useTableSortableState<Row>({
    data: rows,
    defaultSort: [{sortKey: 'name', direction: 'ascending'}],
    comparators: {
      last_used: (a, b) => (a.last_used ?? '').localeCompare(b.last_used ?? ''),
      section: (a, b) => (a.section ?? '').localeCompare(b.section ?? '') || a.name.localeCompare(b.name),
    },
  });
  const sortable = useTableSortable<Row>(sortConfig);
  const rowClick = openOnClick<Row>(i => setSelected(i.name), i => i.name === selected);

  const current = items.find(i => i.name === selected);
  const columns: TableColumn<Row>[] = [
    {
      key: 'name',
      header: 'Name',
      width: proportional(3),
      sortable: true,
      renderCell: i => (
        <Link
          type="code"
          color={i.retired ? 'secondary' : 'primary'}
          onClick={() => setSelected(i.name)}
          isStandalone
          maxLines={1}>
          {i.name}
        </Link>
      ),
    },
    {
      key: 'status',
      header: 'Status',
      width: pixel(160),
      sortable: true,
      renderCell: i => <StatusToken item={i} />,
    },
  ];
  // With the panel open there is room for the name and status only.
  if (!current || isNarrow) {
    if (!isNarrow) {
      columns.push(
        {
          key: 'section',
          header: 'Section',
          width: pixel(140),
          sortable: true,
          renderCell: i => (
            <Text color="secondary" maxLines={1}>
              {i.section}
            </Text>
          ),
        },
        {
          key: 'note',
          header: 'Note',
          width: proportional(4),
          renderCell: i => (
            <Text color="secondary" maxLines={1}>
              {i.note}
            </Text>
          ),
        },
      );
    }
    if (!isSmall) {
      columns.push({
        key: 'last_used',
        header: 'Last used',
        width: pixel(140),
        sortable: true,
        renderCell: i =>
          i.last_used ? (
            <Timestamp value={i.last_used} />
          ) : (
            <Text type="supporting" color="secondary">
              Not logged
            </Text>
          ),
      });
    }
  }
  columns.push({
    key: 'copy',
    header: '',
    width: pixel(88),
    renderCell: i => (
      <IconButton
        label={`Copy the value of ${i.name}`}
        tooltip="Copy value"
        variant="ghost"
        size="sm"
        icon={<Icon icon="copy" />}
        isDisabled={isLocked || !!i.retired}
        clickAction={() => copy(i.name)}
      />
    ),
  });

  const panel = current && (
    <SecretPanel
      key={current.name}
      item={current}
      logStart={logStart}
      isLocked={isLocked}
      onClose={() => setSelected(undefined)}
      reload={reload}
      fail={fail}
    />
  );
  const isFiltered = query !== '' || show !== 'all' || section !== null;

  return (
    <>
      <Layout
        height="fill"
        header={
          <LayoutHeader hasDivider padding={4}>
            <VStack gap={4}>
              <HStack gap={3} vAlign="center" wrap="wrap">
                <StackItem size="fill">
                  <Heading level={1}>Secrets</Heading>
                </StackItem>
                <Text type="supporting" color="secondary">
                  {isFiltered ? `${rows.length} of ${items.length}` : items.length === 1 ? '1 secret' : `${items.length} secrets`}
                </Text>
                <Button label="Add secret" variant="primary" isDisabled={isLocked} onClick={() => setAdding(true)} />
              </HStack>
              <HStack gap={3} vAlign="center" wrap="wrap">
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
                    hasClear
                    hasAutoFocus
                    width="100%"
                    autoComplete="off"
                    hasSpellCheck={false}
                  />
                </StackItem>
                <Selector
                  label="Section"
                  isLabelHidden
                  placeholder="Any section"
                  options={sections}
                  value={section}
                  onChange={setSection}
                  hasClear
                  hasSearch
                  width={180}
                />
                <Selector
                  label="Show"
                  isLabelHidden
                  options={Object.entries(shows).map(([value, label]) => ({value, label}))}
                  value={show}
                  onChange={v => setShow((v as Show | null) ?? 'all')}
                  width={250}
                />
              </HStack>
            </VStack>
          </LayoutHeader>
        }
        content={
          <LayoutContent padding={0} label="Secrets">
            <Table<Row>
              data={sortedData}
              columns={columns}
              idKey="name"
              density="balanced"
              dividers="rows"
              textOverflow="truncate"
              hasHover
              plugins={{sortable, rowClick, contentLine: onContentLine<Row>()}}
              emptyState={
                isFiltered ? (
                  <EmptyState
                    title="Nothing matches"
                    description="Try another word, or clear the filters."
                    actions={
                      <Button
                        label="Clear filters"
                        onClick={() => {
                          setQuery('');
                          setShow('all');
                          setSection(null);
                        }}
                      />
                    }
                  />
                ) : (
                  <EmptyState title="No secrets yet" description="Copy a key, then choose Add secret." />
                )
              }
            />
          </LayoutContent>
        }
        end={
          panel && !isNarrow ? (
            <LayoutPanel width={440} hasDivider isScrollable padding={4} label={`Details of ${current.name}`}>
              {panel}
            </LayoutPanel>
          ) : undefined
        }
      />
      {isNarrow && (
        <Drawer isOpen={!!panel} onOpenChange={o => !o && setSelected(undefined)} label="Details" width={440}>
          {panel}
        </Drawer>
      )}
      <PasteDialog
        isOpen={adding}
        onOpenChange={setAdding}
        sections={sections}
        taken={items.map(i => i.name)}
        fail={fail}
        onStored={async name => {
          await reload();
          setSelected(name);
        }}
      />
    </>
  );
}
