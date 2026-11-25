import {useCallback, useEffect, useMemo, useRef, useState} from 'react';
import {Banner} from '@astryxdesign/core/Banner';
import {Button} from '@astryxdesign/core/Button';
import {EmptyState} from '@astryxdesign/core/EmptyState';
import {HStack} from '@astryxdesign/core/HStack';
import {Link} from '@astryxdesign/core/Link';
import {MetadataList, MetadataListItem} from '@astryxdesign/core/MetadataList';
import {SegmentedControl, SegmentedControlItem} from '@astryxdesign/core/SegmentedControl';
import {Selector} from '@astryxdesign/core/Selector';
import {StackItem} from '@astryxdesign/core/Stack';
import {Table, pixel, proportional, type TableColumn} from '@astryxdesign/core/Table';
import {Heading, Text} from '@astryxdesign/core/Text';
import {TextInput} from '@astryxdesign/core/TextInput';
import {Timestamp} from '@astryxdesign/core/Timestamp';
import {VisuallyHidden} from '@astryxdesign/core/VisuallyHidden';
import {VStack} from '@astryxdesign/core/VStack';
import {useMediaQuery} from '@astryxdesign/core/hooks';
import {api, type Log, type LogEvent} from './api';
import {listKeyDown, useListKeys} from './keys';
import {OutcomeToken} from './tokens';
import {capitalize, dayLabel, opLabel, whoLabel} from './words';
import {onContentLine, rows as rowPlugin, showSelectedRow, step} from './table';
import {useIsWide, Workspace} from './Workspace';

type Row = LogEvent & Record<string, unknown>;

const page = 100;

export function AuditLog({fail}: {fail: (err: unknown) => string}) {
  const [pattern, setPattern] = useState('');
  const [agent, setAgent] = useState<string | null>(null);
  const [since, setSince] = useState('7d');
  const [lookups, setLookups] = useState(false);
  const [limit, setLimit] = useState(page);
  const [log, setLog] = useState<Log>();
  const [error, setError] = useState('');
  const search = useRef<HTMLInputElement>(null);
  const [selected, setSelected] = useState<number>();
  const isWide = useIsWide();
  const isMedium = useMediaQuery('(min-width: 900px)');
  const isSmall = useMediaQuery('(max-width: 640px)');

  const load = useCallback(async () => {
    try {
      setLog(await api.log({pattern, agent: agent ?? '', since, lookups, limit}));
      setError('');
    } catch (err) {
      setError(fail(err));
    }
  }, [pattern, agent, since, lookups, limit, fail]);
  useEffect(() => {
    const t = setTimeout(load, 150); // wait for a pause in typing
    return () => clearTimeout(t);
  }, [load]);

  const events = (log?.events ?? []) as Row[];
  // With room for it, the details show the latest request until one is chosen.
  const current = events.find(e => e.seq === selected) ?? (isWide ? events[0] : undefined);
  const firsts = useMemo(() => {
    const out = new Set<number>();
    events.forEach((e, n) => {
      if (n === 0 || dayLabel(e.time) !== dayLabel(events[n - 1]!.time)) {
        out.add(e.seq);
      }
    });
    return out;
  }, [events]);

  const move = (by: 1 | -1) => {
    const next = step(events, e => e === current, by);
    if (next) {
      setSelected(next.seq);
      showSelectedRow();
    }
  };
  useListKeys({move, search: () => search.current?.focus()}, isWide);

  const columns: TableColumn<Row>[] = [
    {
      key: 'time',
      header: 'Time',
      width: pixel(92),
      renderCell: e => <Timestamp value={e.time} format="system_time" size="sm" hasTooltip={false} />,
    },
    {
      key: 'who',
      header: 'Who',
      width: isSmall ? proportional(1) : pixel(200),
      renderCell: e => (
        <Text size="sm" maxLines={1}>
          {whoLabel(e)}
        </Text>
      ),
    },
    {
      key: 'op',
      header: 'What',
      width: isSmall ? proportional(1) : pixel(160),
      renderCell: e => (
        <Link size="sm" color="primary" isStandalone maxLines={1} onClick={() => setSelected(e.seq)}>
          {capitalize(opLabel(e))}
        </Link>
      ),
    },
    {
      key: 'key',
      header: 'Secret',
      width: proportional(3),
      renderCell: e => (
        <Text type="code" size="sm" maxLines={1}>
          {e.key}
        </Text>
      ),
    },
  ];
  if (isMedium) {
    columns.unshift({
      key: 'day',
      header: 'Day',
      width: pixel(124),
      renderCell: e =>
        firsts.has(e.seq) && (
          <Text size="sm" weight="medium">
            {dayLabel(e.time)}
          </Text>
        ),
    });
    columns.push({
      key: 'where',
      header: 'Where',
      width: proportional(2),
      renderCell: e => (
        <Text size="sm" color="secondary" maxLines={1}>
          {e.where}
          {e.branch ? ` (${e.branch})` : ''}
        </Text>
      ),
    });
  }
  columns.push({
    key: 'outcome',
    header: 'Result',
    width: pixel(116),
    renderCell: e => <OutcomeToken value={e.outcome} />,
  });

  return (
    <Workspace
      label="Audit log"
      detailsLabel="Request"
      isOpen={!!current}
      onClose={() => setSelected(undefined)}
      header={
        <VStack gap={3}>
          <VisuallyHidden>
            <Heading level={1}>Audit log</Heading>
          </VisuallyHidden>
          {error && <Banner status="error" title={error} />}
          <HStack gap={3} vAlign="center">
            <StackItem size="fill">
              <TextInput
                ref={search}
                label="Search the audit log"
                isLabelHidden
                type="search"
                placeholder="Search names"
                startIcon="search"
                value={pattern}
                onChange={setPattern}
                onKeyDown={listKeyDown(move)}
                hasClear
                hasAutoFocus
                width="100%"
                autoComplete="off"
                hasSpellCheck={false}
              />
            </StackItem>
            <Selector
              label="Agent"
              isLabelHidden
              placeholder="Anyone"
              options={[...(log?.agents ?? []), {value: 'none', label: 'No agent'}]}
              value={agent}
              onChange={setAgent}
              hasClear
              width={isSmall ? 130 : 180}
            />
          </HStack>
          <HStack gap={3} vAlign="center" wrap="wrap">
            <SegmentedControl
              label="Show"
              size="sm"
              value={lookups ? 'all' : 'uses'}
              onChange={v => setLookups(v === 'all')}>
              <SegmentedControlItem value="uses" label="Uses and changes" />
              <SegmentedControlItem value="all" label="Everything" />
            </SegmentedControl>
            <SegmentedControl label="Period" size="sm" value={since} onChange={setSince}>
              <SegmentedControlItem value="24h" label="Day" />
              <SegmentedControlItem value="7d" label="Week" />
              <SegmentedControlItem value="30d" label="Month" />
              <SegmentedControlItem value="" label="All time" />
            </SegmentedControl>
          </HStack>
        </VStack>
      }
      list={
        <VStack gap={3}>
          <Table<Row>
            data={events}
            columns={columns}
            idKey="seq"
            density="compact"
            dividers="none"
            textOverflow="truncate"
            hasHover
            plugins={{
              rows: rowPlugin<Row>({
                open: e => setSelected(e.seq),
                isSelected: e => e === current,
                startsGroup: e => firsts.has(e.seq),
              }),
              contentLine: onContentLine<Row>(),
            }}
            emptyState={
              log ? <EmptyState title="No requests" description="Try a longer period or another name." /> : false
            }
          />
          {log?.more && (
            <HStack hAlign="center">
              <Button label="Show more" variant="ghost" onClick={() => setLimit(limit + page)} />
            </HStack>
          )}
        </VStack>
      }
      details={current && <Details event={current} />}
    />
  );
}

function Details({event: e}: {event: LogEvent}) {
  const rows: [string, string | undefined][] = [
    ['Reason', e.reason?.endsWith('sec ui') ? undefined : e.reason],
    ['Detail', e.detail],
    ['Command', e.command],
    ['Where', [e.where, e.branch && `(${e.branch})`].filter(Boolean).join(' ')],
    ['Process', e.process],
    ['Session', e.session],
    [
      'Agent',
      e.agent &&
        (e.verified ? `${e.agent}, its process is a parent of the caller` : `${e.agent}, claimed by the caller only`),
    ],
  ];
  return (
    <VStack gap={5}>
      <VStack gap={1}>
        <Heading level={2} wordBreak="break-word">
          {e.key || capitalize(opLabel(e))}
        </Heading>
        <HStack gap={2} vAlign="center" wrap="wrap">
          <OutcomeToken value={e.outcome} />
          <Text type="supporting" color="secondary">
            {whoLabel(e)}, {opLabel(e)}
          </Text>
        </HStack>
      </VStack>
      <MetadataList label={{position: 'top'}}>
        <MetadataListItem label="When">
          <Timestamp value={e.time} format="system_date_time" type="body" color="primary" />
        </MetadataListItem>
        {rows
          .filter(([, v]) => v)
          .map(([k, v]) => (
            <MetadataListItem key={k} label={k}>
              <Text wordBreak="break-word">{v}</Text>
            </MetadataListItem>
          ))}
      </MetadataList>
    </VStack>
  );
}
