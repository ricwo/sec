import {useCallback, useEffect, useState} from 'react';
import {AlertDialog} from '@astryxdesign/core/AlertDialog';
import {Button} from '@astryxdesign/core/Button';
import {FormLayout} from '@astryxdesign/core/FormLayout';
import {HStack} from '@astryxdesign/core/HStack';
import {Icon} from '@astryxdesign/core/Icon';
import {IconButton} from '@astryxdesign/core/IconButton';
import {List, ListItem} from '@astryxdesign/core/List';
import {MoreMenu} from '@astryxdesign/core/MoreMenu';
import {StackItem} from '@astryxdesign/core/Stack';
import {Heading, Text} from '@astryxdesign/core/Text';
import {TextArea} from '@astryxdesign/core/TextArea';
import {TextInput} from '@astryxdesign/core/TextInput';
import {Timestamp} from '@astryxdesign/core/Timestamp';
import {Token} from '@astryxdesign/core/Token';
import {VStack} from '@astryxdesign/core/VStack';
import {api, type Item, type LogEvent, type Version} from './api';
import {useNotify} from './notify';
import {useCopy} from './copy';
import {opLabel, Outcome, whoLabel} from './AuditLog';
import {Conflict} from './Conflicts';
import {PasteDialog} from './PasteDialog';
import {StatusToken} from './StatusToken';

type Draft = {status?: string; section?: string; note?: string};

export function SecretPanel({
  item,
  logStart,
  isLocked,
  host,
  onClose,
  reload,
  fail,
}: {
  item: Item;
  logStart?: string;
  isLocked: boolean;
  host: string;
  onClose: () => void;
  reload: () => Promise<void>;
  fail: (err: unknown) => string;
}) {
  const [draft, setDraft] = useState<Draft>({}); // only the fields typed in
  const [history, setHistory] = useState<Version[]>();
  const [events, setEvents] = useState<LogEvent[]>();
  const [replacing, setReplacing] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const {done, failed} = useNotify(fail);
  const copy = useCopy(fail);
  const retired = !!item.retired;
  const readOnly = isLocked || !!item.conflict;

  const saved = {status: item.status ?? '', section: item.section ?? '', note: item.note ?? ''};
  const form = {...saved, ...draft};
  // Only these are sent: the list may be older than a change made elsewhere,
  // such as a revocation, and saving a note must not undo that.
  const changes: Draft = {};
  for (const k of ['status', 'section', 'note'] as const) {
    if (draft[k] !== undefined && draft[k] !== saved[k]) {
      changes[k] = draft[k];
    }
  }
  const isChanged = Object.keys(changes).length > 0;

  const load = useCallback(async () => {
    try {
      const [h, l] = await Promise.all([
        api.history(item.name),
        api.log({pattern: item.name, exact: true, limit: 8}),
      ]);
      setHistory(h.toReversed());
      setEvents(l.events);
    } catch (err) {
      failed(err);
    }
  }, [item.name, failed]);
  // After a pause, as the arrow keys may be on their way to another secret, and
  // sec logs each look at a history.
  useEffect(() => {
    const t = setTimeout(load, 250);
    return () => clearTimeout(t);
  }, [load, item.updated, isLocked]);

  const change = async (c: Draft, message: string) => {
    try {
      const r = await api.edit(item.name, c);
      done(r.message === 'nothing changed' ? 'Nothing changed.' : message);
      // What was sent is saved; anything else typed stays.
      setDraft(d => Object.fromEntries(Object.entries(d).filter(([k]) => !(k in c))));
      await reload();
    } catch (err) {
      failed(err);
    }
  };

  return (
    <VStack gap={6}>
      <VStack gap={4}>
        <VStack gap={1}>
          <HStack gap={2} vAlign="start">
            <StackItem size="fill">
              <Heading level={2} wordBreak="break-word">
                {item.name}
              </Heading>
            </StackItem>
            <IconButton label="Close details" variant="ghost" size="sm" icon={<Icon icon="close" />} onClick={onClose} />
          </HStack>
          <HStack gap={2} vAlign="center" wrap="wrap">
            <StatusToken item={item} />
            <Text type="supporting" color="secondary">
              {item.section}
            </Text>
            {item.updated && (
              <HStack gap={1} vAlign="center">
                <Text type="supporting" color="secondary">
                  changed
                </Text>
                <Timestamp value={item.updated} />
              </HStack>
            )}
          </HStack>
        </VStack>
        <HStack gap={2} vAlign="center" wrap="wrap">
          <Button
            label="Copy value"
            variant="primary"
            style={{flex: 'none'}}
            icon={<Icon icon="copy" />}
            isDisabled={isLocked || retired}
            clickAction={() => copy(item.name)}
          />
          <Button label="Replace" style={{flex: 'none'}} isDisabled={readOnly} onClick={() => setReplacing(true)} />
          <StackItem size="fill">{null}</StackItem>
          <MoreMenu
            label="More actions"
            alignment="end"
            isDisabled={readOnly}
            items={[
              {
                label: retired ? 'Put back in use' : 'Retire',
                onClick: () =>
                  void change(
                    {status: retired ? 'ACTIVE' : 'INACTIVE'},
                    retired ? `${item.name} is in use again.` : `${item.name} is retired. sec will not hand it out.`,
                  ),
              },
              {
                label: 'Mark as working',
                isDisabled: item.status === 'ACTIVE',
                onClick: () => void change({status: 'ACTIVE'}, `${item.name} is marked as ACTIVE.`),
              },
              {type: 'divider'},
              {label: 'Delete', variant: 'destructive', onClick: () => setDeleting(true)},
            ]}
          />
        </HStack>
      </VStack>

      {item.conflict && <Conflict name={item.name} isLocked={isLocked} host={host} reload={reload} fail={fail} />}

      {!item.conflict && (
        <FormLayout>
          <TextInput
            label="Status"
            value={form.status}
            onChange={status => setDraft({...draft, status})}
            isDisabled={readOnly}
            description="INACTIVE, REVOKED and EXPIRED stop sec from handing it out."
            autoComplete="off"
            hasSpellCheck={false}
          />
          <TextInput label="Section" value={form.section} onChange={section => setDraft({...draft, section})} isDisabled={readOnly} autoComplete="off" />
          <TextArea label="Note" value={form.note} onChange={note => setDraft({...draft, note})} isDisabled={readOnly} rows={3} />
          {isChanged && !readOnly && (
            <HStack gap={2} hAlign="end">
              <Button label="Discard" variant="ghost" onClick={() => setDraft({})} />
              <Button
                label="Save"
                variant="primary"
                clickAction={() => change(changes, `Saved ${item.name}.`)}
              />
            </HStack>
          )}
        </FormLayout>
      )}

      <VStack gap={2}>
        <Heading level={3}>Uses and changes</Heading>
        {events?.length === 0 && (
          <Text color="secondary">
            None{logStart ? ` since ${new Date(logStart).toLocaleDateString()}` : ''}.
          </Text>
        )}
        <List edge="flush" density="compact">
          {events?.map(e => (
            <ListItem
              key={e.seq}
              label={`${whoLabel(e)}, ${opLabel(e)}`}
              description={e.where || e.reason || undefined}
              endContent={
                <HStack gap={2} vAlign="center">
                  {e.outcome !== 'ok' && <Outcome value={e.outcome} />}
                  <Timestamp value={e.time} format="relative_short" />
                </HStack>
              }
            />
          ))}
        </List>
      </VStack>

      <VStack gap={2}>
        <Heading level={3}>History</Heading>
        <List edge="flush" density="compact">
          {history?.map(v => (
            <ListItem
              key={v.id}
              label={
                v.op === 'delete' ? 'Deleted' : v.length ? `${v.length} characters, ${v.status || 'no status'}` : 'Version'
              }
              description={`${v.host}${v.by ? `, ${v.by}` : ''}`}
              endContent={
                <HStack gap={2} vAlign="center">
                  {v.head && <Token size="sm" color="green" label="current" />}
                  <Timestamp value={v.time} format="relative_short" />
                </HStack>
              }
            />
          ))}
        </List>
      </VStack>

      <VStack gap={2}>
        <Heading level={3}>In a terminal</Heading>
        <Text type="code" size="sm" wordBreak="break-all">
          sec run {item.name} -- CMD
        </Text>
      </VStack>

      <PasteDialog
        isOpen={replacing}
        onOpenChange={setReplacing}
        replace={item.name}
        fail={fail}
        onStored={reload}
      />
      <AlertDialog
        isOpen={deleting}
        onOpenChange={setDeleting}
        title={`Delete ${item.name}?`}
        description="Commands and agents that use it will fail, here and on every machine after the next sync. Its history stays in the store."
        actionLabel="Delete"
        onAction={async () => {
          try {
            await api.remove(item.name);
            done(`Deleted ${item.name}.`);
            setDeleting(false);
            onClose();
            await reload();
          } catch (err) {
            setDeleting(false);
            failed(err);
          }
        }}
      />
    </VStack>
  );
}
