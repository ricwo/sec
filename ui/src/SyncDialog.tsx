import {useState} from 'react';
import {Banner} from '@astryxdesign/core/Banner';
import {Button} from '@astryxdesign/core/Button';
import {Code} from '@astryxdesign/core/Code';
import {CodeBlock} from '@astryxdesign/core/CodeBlock';
import {Dialog, DialogHeader} from '@astryxdesign/core/Dialog';
import {EmptyState} from '@astryxdesign/core/EmptyState';
import {HStack} from '@astryxdesign/core/HStack';
import {Layout, LayoutContent, LayoutFooter} from '@astryxdesign/core/Layout';
import {List, ListItem} from '@astryxdesign/core/List';
import {Text} from '@astryxdesign/core/Text';
import {VStack} from '@astryxdesign/core/VStack';
import {Ago} from './Ago';
import {api, type Status, type SyncResult} from './api';

export function SyncDialog({
  isOpen,
  onOpenChange,
  onSettle,
  status,
  reload,
  fail,
}: {
  isOpen: boolean;
  onOpenChange: (isOpen: boolean) => void;
  onSettle: () => void;
  status: Status;
  reload: () => Promise<void>;
  fail: (err: unknown) => string;
}) {
  const [result, setResult] = useState<SyncResult>();
  const [error, setError] = useState('');
  const close = () => {
    onOpenChange(false);
    setResult(undefined);
    setError('');
  };
  const sync = async () => {
    setError('');
    setResult(undefined);
    try {
      const r = await api.sync();
      await reload(); // first, so that Settle has something to show
      setResult(r);
    } catch (err) {
      setError(fail(err));
    }
  };
  return (
    <Dialog isOpen={isOpen} onOpenChange={o => !o && close()} width={560}>
      <Layout
        height="auto"
        header={<DialogHeader title="Sync" subtitle="Exchange changes with your other machines." onOpenChange={close} />}
        content={
          <LayoutContent>
            <VStack gap={4}>
              {error && <Banner status="error" title={error} />}
              {result && (
                <Banner
                  status={result.ok ? 'success' : result.conflicts ? 'warning' : 'error'}
                  title={
                    result.ok ? 'In sync' : result.conflicts ? 'Synced, with conflicts to settle' : 'Not everything synced'
                  }
                  endContent={
                    result.conflicts ? <Button
                        label="Settle"
                        size="sm"
                        onClick={() => {
                          close();
                          onSettle();
                        }}
                      /> : undefined
                  }
                />
              )}
              {result && <CodeBlock code={result.output} language="plaintext" size="sm" width="100%" isWrapped hasCopyButton={false} />}
              {status.remotes.length === 0 ? (
                <EmptyState
                  isCompact
                  title="No machine to sync with yet"
                  description="Run sec sync HOST once in a terminal. It shows up here afterwards."
                />
              ) : (
                !result && (
                  <List edge="outset" density="compact">
                    {status.remotes.map(r => (
                      <ListItem key={r.name} label={r.name} endContent={<Ago time={r.last_sync} />} />
                    ))}
                  </List>
                )
              )}
              {!result && status.remotes.length > 0 && (
                <Text type="supporting" color="secondary">
                  This runs <Code>sec sync</Code>. If ssh needs to ask you something, run it in a terminal.
                </Text>
              )}
            </VStack>
          </LayoutContent>
        }
        footer={
          <LayoutFooter>
            <HStack gap={2} hAlign="end">
              <Button label="Close" variant="ghost" onClick={close} />
              <Button label="Sync now" variant="primary" isDisabled={status.remotes.length === 0} clickAction={sync} />
            </HStack>
          </LayoutFooter>
        }
      />
    </Dialog>
  );
}
