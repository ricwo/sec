import {useCallback, useEffect, useState} from 'react';
import {Banner} from '@astryxdesign/core/Banner';
import {Button} from '@astryxdesign/core/Button';
import {HStack} from '@astryxdesign/core/HStack';
import {StackItem} from '@astryxdesign/core/Stack';
import {Text} from '@astryxdesign/core/Text';
import {Timestamp} from '@astryxdesign/core/Timestamp';
import {VStack} from '@astryxdesign/core/VStack';
import {api, type Conflict as ConflictInfo, type Version} from './api';
import {useNotify} from './notify';

// Conflict shows the versions of a secret that was changed on two machines
// between syncs, and settles which one to keep.
export function Conflict({
  name,
  isLocked,
  host,
  reload,
  fail,
}: {
  name: string;
  isLocked: boolean;
  host: string;
  reload: () => Promise<void>;
  fail: (err: unknown) => string;
}) {
  const [conflict, setConflict] = useState<ConflictInfo>();
  const {done, failed} = useNotify(fail);

  const load = useCallback(async () => {
    try {
      setConflict((await api.conflicts()).find(c => c.name === name));
    } catch (err) {
      failed(err);
    }
  }, [name, failed]);
  useEffect(() => {
    void load();
  }, [load, isLocked]);

  const settle = async (c: ConflictInfo, keep: Version, split: boolean) => {
    try {
      const r = await api.resolve(
        c.name,
        keep.id,
        c.heads.map(h => h.id),
        split,
      );
      done(r.message + '.');
      await reload();
    } catch (err) {
      failed(err);
      await load();
    }
  };

  return (
    <Banner
      status="warning"
      title="Changed on two machines"
      description="Until you choose, the newest version is used."
      collapsible={false}>
      {conflict && (
        <VStack gap={4}>
          {conflict.heads.map(h => (
            <HStack key={h.id} gap={3} vAlign="center">
              <StackItem size="fill">
                <VStack gap={0}>
                  <Text weight="medium" wordBreak="break-word">
                    {h.host}
                    {h.host === host ? ' (here)' : ''}
                    {h.by ? `, ${h.by}` : ''}
                  </Text>
                  <Text type="supporting">{describe(h)}</Text>
                  <Timestamp value={h.time} />
                </VStack>
              </StackItem>
              <Button label="Keep" style={{flex: 'none'}} isDisabled={isLocked} clickAction={() => settle(conflict, h, false)} />
            </HStack>
          ))}
          {conflict.heads.slice(1).some(h => h.op === 'set') && (
            <HStack gap={3} vAlign="center">
              <StackItem size="fill">
                <Text type="supporting" wordBreak="break-word">
                  The newest stays {name}, the others become {name}__2 and so on.
                </Text>
              </StackItem>
              <Button
                label="Keep both"
                style={{flex: 'none'}}
                variant="ghost"
                isDisabled={isLocked}
                clickAction={() => settle(conflict, conflict.heads[0]!, true)}
              />
            </HStack>
          )}
        </VStack>
      )}
    </Banner>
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
