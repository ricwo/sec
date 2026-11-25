import {useCallback, useEffect, useState} from 'react';
import {AlertDialog} from '@astryxdesign/core/AlertDialog';
import {Banner} from '@astryxdesign/core/Banner';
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
import {VStack} from '@astryxdesign/core/VStack';
import {api, ApiError, type Item, type LogEvent, type Version} from './api';
import {Ago} from './Ago';
import {useNotify} from './notify';
import {useCopy} from './copy';
import {Conflict} from './Conflicts';
import {changes as changesOf, drop, fields, keep, overtaken, shown, type as typed, type Draft, type Field} from './drafts';
import {PasteDialog} from './PasteDialog';
import {CurrentToken, OutcomeToken, StatusToken} from './tokens';
import {date, opLabel, whoLabel} from './words';

export function SecretPanel({
  item,
  draft,
  setDraft,
  logStart,
  isLocked,
  host,
  onClose,
  reload,
  fail,
}: {
  item: Item;
  draft: Draft;
  setDraft: (change: (draft: Draft) => Draft) => void;
  logStart?: string;
  isLocked: boolean;
  host: string;
  onClose: () => void;
  reload: () => Promise<void>;
  fail: (err: unknown) => string;
}) {
  const [history, setHistory] = useState<Version[]>();
  const [events, setEvents] = useState<LogEvent[]>();
  const [replacing, setReplacing] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const {done, failed} = useNotify(fail);
  const copy = useCopy(fail);
  const retired = !!item.retired;
  const readOnly = isLocked || !!item.conflict;

  const changes = changesOf(item, draft);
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

  const change = async (c: Partial<Record<Field, string>>, message: string) => {
    try {
      const r = await api.edit(item, c);
      done(r.message === 'nothing changed' ? 'Nothing changed.' : message);
      // What was sent is saved; anything else typed stays.
      setDraft(d => drop(d, fields.filter(f => f in c)));
      await reload();
    } catch (err) {
      failed(err);
      if (err instanceof ApiError && err.changed) {
        await reload(); // shows what changed; what was typed is kept
      }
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
                <Ago time={item.updated} />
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
          <Button label="Replace value" style={{flex: 'none'}} isDisabled={readOnly} onClick={() => setReplacing(true)} />
          <StackItem size="fill">{null}</StackItem>
          <MoreMenu
            label="More actions"
            alignment="end"
            isDisabled={readOnly}
            items={[
              {
                label: 'Mark as ACTIVE',
                isDisabled: item.status === 'ACTIVE',
                onClick: () => void change({status: 'ACTIVE'}, `Marked ${item.name} as ACTIVE.`),
              },
              {
                label: 'Retire (mark as INACTIVE)',
                isDisabled: retired,
                onClick: () => void change({status: 'INACTIVE'}, `Retired ${item.name}. sec will not hand it out.`),
              },
              {type: 'divider'},
              {label: 'Delete', variant: 'destructive', onClick: () => setDeleting(true)},
            ]}
          />
        </HStack>
      </VStack>

      {item.conflict && <Conflict name={item.name} isLocked={isLocked} host={host} reload={reload} fail={fail} />}

      {!readOnly &&
        overtaken(item, draft).map(f => (
          <Banner
            key={f}
            status="warning"
            title={`The ${f} was changed elsewhere`}
            description={item[f] ? `It now says: ${item[f]}` : 'It is now empty.'}
            endContent={
              <HStack gap={2}>
                <Button label="Keep mine" size="sm" onClick={() => setDraft(d => keep(item, d, f))} />
                <Button label="Use that" size="sm" variant="ghost" onClick={() => setDraft(d => drop(d, [f]))} />
              </HStack>
            }
          />
        ))}

      {!item.conflict && (
        <FormLayout>
          <TextInput
            label="Status"
            value={shown(item, draft, 'status')}
            onChange={text => setDraft(d => typed(item, d, 'status', text))}
            isDisabled={readOnly}
            description="INACTIVE, REVOKED and EXPIRED stop sec from handing it out."
            autoComplete="off"
            hasSpellCheck={false}
          />
          <TextInput label="Section" value={shown(item, draft, 'section')} onChange={text => setDraft(d => typed(item, d, 'section', text))} isDisabled={readOnly} autoComplete="off" />
          <TextArea label="Note" value={shown(item, draft, 'note')} onChange={text => setDraft(d => typed(item, d, 'note', text))} isDisabled={readOnly} rows={3} />
          {isChanged && !readOnly && (
            <HStack gap={2} hAlign="end">
              <Button label="Discard" variant="ghost" onClick={() => setDraft(() => ({}))} />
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
            None{logStart ? ` since ${date(new Date(logStart))}` : ''}.
          </Text>
        )}
        <List edge="outset" density="compact">
          {events?.map(e => (
            <ListItem
              key={e.seq}
              label={`${whoLabel(e)}, ${opLabel(e)}`}
              description={e.where || e.reason || undefined}
              endContent={
                <HStack gap={2} vAlign="center">
                  {e.outcome !== 'ok' && <OutcomeToken value={e.outcome} />}
                  <Ago time={e.time} />
                </HStack>
              }
            />
          ))}
        </List>
      </VStack>

      <VStack gap={2}>
        <Heading level={3}>History</Heading>
        <List edge="outset" density="compact">
          {history?.map(v => (
            <ListItem
              key={v.id}
              label={
                v.op === 'delete' ? 'Deleted' : v.length ? `${v.length} characters, ${v.status || 'no status'}` : 'Version'
              }
              description={`${v.host}${v.by ? `, ${v.by}` : ''}`}
              endContent={
                <HStack gap={2} vAlign="center">
                  {v.head && <CurrentToken />}
                  <Ago time={v.time} />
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
            setDraft(() => ({}));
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
