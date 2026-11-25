import {useCallback, useEffect, useState} from 'react';
import {Banner} from '@astryxdesign/core/Banner';
import {Button} from '@astryxdesign/core/Button';
import {Dialog, DialogHeader} from '@astryxdesign/core/Dialog';
import {EmptyState} from '@astryxdesign/core/EmptyState';
import {HStack} from '@astryxdesign/core/HStack';
import {Layout, LayoutContent, LayoutFooter, LayoutHeader} from '@astryxdesign/core/Layout';
import {Link} from '@astryxdesign/core/Link';
import {MetadataList, MetadataListItem} from '@astryxdesign/core/MetadataList';
import {Selector} from '@astryxdesign/core/Selector';
import {StackItem} from '@astryxdesign/core/Stack';
import {Table, pixel, proportional, type TableColumn} from '@astryxdesign/core/Table';
import {Heading, Text} from '@astryxdesign/core/Text';
import {TextInput} from '@astryxdesign/core/TextInput';
import {Timestamp} from '@astryxdesign/core/Timestamp';
import {Token} from '@astryxdesign/core/Token';
import {VStack} from '@astryxdesign/core/VStack';
import {api, type Log, type LogEvent} from './api';
import {onContentLine, openOnClick} from './table';

type Row = LogEvent & Record<string, unknown>;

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

const outcomes: Record<string, {label: string; color: 'green' | 'red' | 'yellow'}> = {
  ok: {label: 'ok', color: 'green'},
  denied: {label: 'denied', color: 'red'},
  error: {label: 'error', color: 'red'},
  locked: {label: 'locked', color: 'yellow'},
  not_found: {label: 'not found', color: 'yellow'},
};

export function Outcome({value}: {value: string}) {
  const o = outcomes[value] ?? {label: value, color: 'yellow' as const};
  return <Token size="sm" color={o.color} label={o.label} />;
}

const page = 100;

export function AuditLog({fail}: {fail: (err: unknown) => string}) {
  const [pattern, setPattern] = useState('');
  const [agent, setAgent] = useState<string | null>(null);
  const [since, setSince] = useState('7d');
  const [lookups, setLookups] = useState(false);
  const [limit, setLimit] = useState(page);
  const [log, setLog] = useState<Log>();
  const [error, setError] = useState('');
  const [open, setOpen] = useState<LogEvent>();
  const [shown, setShown] = useState<LogEvent>(); // kept while the dialog closes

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

  const show = (e: LogEvent) => {
    setOpen(e);
    setShown(e);
  };
  const columns: TableColumn<Row>[] = [
    {key: 'time', header: 'When', width: pixel(170), renderCell: e => <Timestamp value={e.time} />},
    {
      key: 'who',
      header: 'Who',
      width: proportional(2),
      renderCell: e => <Text maxLines={1}>{whoLabel(e)}</Text>,
    },
    {
      key: 'op',
      header: 'What',
      width: proportional(2),
      renderCell: e => (
        <Link color="primary" isStandalone maxLines={1} onClick={() => show(e)}>
          {opLabel(e)}
        </Link>
      ),
    },
    {
      key: 'key',
      header: 'Secret',
      width: proportional(3),
      renderCell: e => (
        <Text type="code" maxLines={1}>
          {e.key}
        </Text>
      ),
    },
    {
      key: 'where',
      header: 'Where',
      width: proportional(3),
      renderCell: e => (
        <Text color="secondary" maxLines={1}>
          {e.where}
          {e.branch ? ` (${e.branch})` : ''}
        </Text>
      ),
    },
    {key: 'outcome', header: 'Result', width: pixel(140), renderCell: e => <Outcome value={e.outcome} />},
  ];

  return (
    <>
      <Layout
        height="fill"
        header={
          <LayoutHeader hasDivider padding={4}>
            <VStack gap={4}>
              <Heading level={1}>Audit log</Heading>
              <HStack gap={3} vAlign="center" wrap="wrap">
                <StackItem size="fill">
                  <TextInput
                    label="Secret"
                    isLabelHidden
                    type="search"
                    placeholder="Search by secret name"
                    startIcon="search"
                    value={pattern}
                    onChange={setPattern}
                    hasClear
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
                  width={180}
                />
                <Selector
                  label="Show"
                  isLabelHidden
                  options={[
                    {value: 'uses', label: 'Uses and changes'},
                    {value: 'all', label: 'Everything'},
                  ]}
                  value={lookups ? 'all' : 'uses'}
                  onChange={v => setLookups(v === 'all')}
                  width={230}
                />
                <Selector
                  label="Period"
                  isLabelHidden
                  options={[
                    {value: '24h', label: 'Last day'},
                    {value: '7d', label: 'Last 7 days'},
                    {value: '30d', label: 'Last 30 days'},
                    {value: '', label: 'All time'},
                  ]}
                  value={since}
                  onChange={v => setSince(v ?? '')}
                  width={180}
                />
              </HStack>
            </VStack>
          </LayoutHeader>
        }
        content={
          <LayoutContent padding={0} label="Audit log">
            <VStack gap={4}>
              {error && <Banner container="section" status="error" title={error} />}
              <Table<Row>
                data={(log?.events ?? []) as Row[]}
                columns={columns}
                idKey="seq"
                density="balanced"
                dividers="rows"
                textOverflow="truncate"
                hasHover
                plugins={{rowClick: openOnClick<Row>(show), contentLine: onContentLine<Row>()}}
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
          </LayoutContent>
        }
      />
      <Dialog isOpen={!!open} onOpenChange={o => !o && setOpen(undefined)} width={640}>
        {shown && (
          <Layout
            height="auto"
            header={
              <DialogHeader
                title={`${whoLabel(shown)}, ${opLabel(shown)}`}
                subtitle={shown.key}
                onOpenChange={() => setOpen(undefined)}
              />
            }
            content={
              <LayoutContent>
                <Details event={shown} />
              </LayoutContent>
            }
            footer={
              <LayoutFooter>
                <HStack hAlign="end">
                  <Button label="Close" onClick={() => setOpen(undefined)} />
                </HStack>
              </LayoutFooter>
            }
          />
        )}
      </Dialog>
    </>
  );
}

function Details({event: e}: {event: LogEvent}) {
  const rows: [string, string | undefined][] = [
    ['Reason', e.reason],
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
    <MetadataList>
      <MetadataListItem label="When">
        <Timestamp value={e.time} format="system_date_time" type="body" color="primary" />
      </MetadataListItem>
      <MetadataListItem label="Result">
        <Outcome value={e.outcome} />
      </MetadataListItem>
      {rows
        .filter(([, v]) => v)
        .map(([k, v]) => (
          <MetadataListItem key={k} label={k}>
            <Text wordBreak="break-word">{v}</Text>
          </MetadataListItem>
        ))}
    </MetadataList>
  );
}
