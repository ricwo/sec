import {useCallback, useEffect, useState} from 'react';
import {Banner} from '@astryxdesign/core/Banner';
import {Button} from '@astryxdesign/core/Button';
import {Divider} from '@astryxdesign/core/Divider';
import {EmptyState} from '@astryxdesign/core/EmptyState';
import {HStack} from '@astryxdesign/core/HStack';
import {Layout, LayoutContent, LayoutHeader} from '@astryxdesign/core/Layout';
import {List, ListItem} from '@astryxdesign/core/List';
import {StackItem} from '@astryxdesign/core/Stack';
import {Heading, Text} from '@astryxdesign/core/Text';
import {Timestamp} from '@astryxdesign/core/Timestamp';
import {useToast} from '@astryxdesign/core/Toast';
import {VStack} from '@astryxdesign/core/VStack';
import {api, type Conflict, type Version} from './api';

export function Conflicts({
  names,
  isLocked,
  host,
  reload,
  fail,
}: {
  names: string[];
  isLocked: boolean;
  host: string;
  reload: () => Promise<void>;
  fail: (err: unknown) => string;
}) {
  const [conflicts, setConflicts] = useState<Conflict[]>();
  const [error, setError] = useState('');
  const toast = useToast();

  const load = useCallback(async () => {
    try {
      setConflicts(await api.conflicts());
      setError('');
    } catch (err) {
      setError(fail(err));
    }
  }, [fail]);
  const which = names.join(' ');
  useEffect(() => {
    void load();
  }, [load, which, isLocked]);

  const settle = async (c: Conflict, keep: Version, split: boolean) => {
    try {
      const r = await api.resolve(
        c.name,
        keep.id,
        c.heads.map(h => h.id),
        split,
      );
      toast({body: r.message + '.', uniqueID: 'action'});
      await reload();
    } catch (err) {
      toast({type: 'error', body: fail(err), uniqueID: 'action'});
    }
    await load();
  };

  return (
    <Layout
      height="fill"
      contentWidth={960}
      header={
        <LayoutHeader hasDivider padding={4}>
          <VStack gap={1}>
            <Heading level={1}>Conflicts</Heading>
            <Text color="secondary">Secrets changed on two machines between syncs. Until you settle one, the newest is used.</Text>
          </VStack>
        </LayoutHeader>
      }
      content={
        <LayoutContent padding={4} label="Conflicts">
          {error && <Banner status="error" title={error} />}
          {conflicts?.length === 0 && (
            <EmptyState title="No conflicts" description="Every secret has one current version." headingLevel={2} />
          )}
          <VStack gap={6}>
            {conflicts?.map((c, n) => (
              <VStack key={c.name} gap={3}>
                {n > 0 && <Divider />}
                <HStack gap={3} vAlign="center" wrap="wrap">
                  <StackItem size="fill">
                    <Heading level={2}>{c.name}</Heading>
                  </StackItem>
                  {c.heads.slice(1).some(h => h.op === 'set') && (
                    <Button
                      label="Keep both"
                      isDisabled={isLocked}
                      tooltip={`The newest stays ${c.name}; the others become ${c.name}__2 and so on`}
                      clickAction={() => settle(c, c.heads[0]!, true)}
                    />
                  )}
                </HStack>
                <List hasDividers edge="flush">
                  {c.heads.map(h => (
                    <ListItem
                      key={h.id}
                      label={`${h.host}${h.host === host ? ' (here)' : ''}${h.by ? `, ${h.by}` : ''}`}
                      description={<Text type="supporting">{describe(h)}</Text>}
                      endContent={
                        <HStack gap={3} vAlign="center">
                          <Timestamp value={h.time} />
                          <Button label="Keep this" isDisabled={isLocked} clickAction={() => settle(c, h, false)} />
                        </HStack>
                      }
                    />
                  ))}
                </List>
              </VStack>
            ))}
          </VStack>
        </LayoutContent>
      }
    />
  );
}

function describe(v: Version): string {
  if (v.op === 'delete') {
    return 'Deleted';
  }
  // Equal fingerprints mean equal values; they reveal nothing else.
  const value = v.value_fp ? `value ${v.value_fp} (${v.length} characters)` : 'value hidden while locked';
  return [v.status, value, v.note].filter(Boolean).join(', ');
}
