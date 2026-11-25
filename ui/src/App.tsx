import {useCallback, useEffect, useRef, useState} from 'react';
import {AppShell} from '@astryxdesign/core/AppShell';
import {Badge} from '@astryxdesign/core/Badge';
import {Banner} from '@astryxdesign/core/Banner';
import {Button} from '@astryxdesign/core/Button';
import {Center} from '@astryxdesign/core/Center';
import {Code} from '@astryxdesign/core/Code';
import {EmptyState} from '@astryxdesign/core/EmptyState';
import {HStack} from '@astryxdesign/core/HStack';
import {Spinner} from '@astryxdesign/core/Spinner';
import {Text} from '@astryxdesign/core/Text';
import {TopNav, TopNavHeading, TopNavItem} from '@astryxdesign/core/TopNav';
import {api, ApiError, message, start, type Item, type Status} from './api';
import {AuditLog} from './AuditLog';
import type {Draft, Drafts} from './drafts';
import {Secrets, type Show} from './Secrets';
import {SyncDialog} from './SyncDialog';
import {backdrop, contentLine} from './Workspace';

type View = 'secrets' | 'log';

function viewFromHash(): View {
  return location.hash === '#log' ? 'log' : 'secrets';
}

const statusEvery = 4000;

export function App() {
  const [ready, setReady] = useState(false);
  const [ended, setEnded] = useState('');
  const [status, setStatus] = useState<Status>();
  const [items, setItems] = useState<Item[]>();
  // Whether sec was locked when the items were fetched; undefined if unknown.
  const [itemsLocked, setItemsLocked] = useState<boolean>();
  const [logStart, setLogStart] = useState<string>();
  const [listError, setListError] = useState('');
  const [view, setView] = useState<View>('secrets');
  const [show, setShow] = useState<Show>('all');
  const [drafts, setDrafts] = useState<Drafts>({});
  const setDraft = useCallback(
    (name: string, change: (draft: Draft) => Draft) => setDrafts(d => ({...d, [name]: change(d[name] ?? {})})),
    [],
  );
  const [syncOpen, setSyncOpen] = useState(false);

  const fail = useCallback((err: unknown) => {
    if (err instanceof ApiError && err.ended) {
      setEnded(message(err));
    }
    return message(err);
  }, []);

  const reload = useCallback(async () => {
    try {
      // The status first: if sec is locked or unlocked in between, the next
      // check sees a difference and fetches the list again.
      const before = await api.status();
      const l = await api.list(); // starts the daemon if it is not running
      setItems(l.items);
      setItemsLocked(before.running ? before.locked : undefined);
      setLogStart(l.log_start);
      setStatus(before.running ? before : await api.status());
      setListError('');
    } catch (err) {
      setListError(fail(err));
    }
  }, [fail]);

  // StrictMode runs effects twice in development; the link's token works once.
  const started = useRef(false);
  useEffect(() => {
    if (started.current) {
      return;
    }
    started.current = true;
    start()
      .then(() => {
        setView(viewFromHash());
        setReady(true);
      })
      .catch(err => setEnded(message(err)));
  }, []);

  useEffect(() => {
    const onHash = () => setView(viewFromHash());
    addEventListener('hashchange', onHash);
    return () => removeEventListener('hashchange', onHash);
  }, []);

  useEffect(() => {
    if (ready) {
      void reload();
    }
  }, [ready, reload]);

  // Notice when sec is locked or unlocked elsewhere, or a sync there brings or
  // settles a conflict. This check is not logged;
  // listing the secrets is, so that happens only when something changed.
  const shownConflicts = (items ?? [])
    .filter(i => i.conflict)
    .map(i => i.name)
    .sort()
    .join(' ');
  const triedConflicts = useRef<string>(undefined); // so that a difference is followed up once
  useEffect(() => {
    if (!ready || ended) {
      return;
    }
    const t = setInterval(async () => {
      if (document.hidden) {
        return;
      }
      try {
        const s = await api.status();
        setStatus(s);
        const conflicts = [...s.conflicts].sort().join(' ');
        if (conflicts === shownConflicts) {
          triedConflicts.current = undefined;
        }
        const isNewConflict = conflicts !== shownConflicts && conflicts !== triedConflicts.current;
        if (s.running && (s.locked !== itemsLocked || isNewConflict)) {
          triedConflicts.current = conflicts;
          void reload();
        }
      } catch (err) {
        fail(err);
      }
    }, statusEvery);
    return () => clearInterval(t);
  }, [ready, ended, itemsLocked, shownConflicts, reload, fail]);

  if (ended) {
    return (
      <Center height="100dvh">
        <EmptyState title="Run sec ui again" description={ended} headingLevel={1} />
      </Center>
    );
  }
  if (!ready || !status || !items) {
    return (
      <Center height="100dvh">
        {listError ? (
          <EmptyState
            title="sec did not answer"
            description={listError}
            headingLevel={1}
            actions={<Button label="Try again" onClick={() => void reload()} />}
          />
        ) : (
          <Spinner size="lg" aria-label="Loading" />
        )}
      </Center>
    );
  }

  const conflicts = status.conflicts.length;
  // Nothing can be changed, nor copied, on the strength of a locked listing.
  const isLocked = !status.running || status.locked || itemsLocked !== false;
  return (
    <AppShell
      height="fill"
      variant="wash"
      style={backdrop}
      topNav={
        <TopNav
          label="Main navigation"
          style={{...backdrop, ...contentLine}}
          heading={
            <TopNavHeading
              heading="sec"
              subheading={status.host}
              style={{marginInlineStart: 'calc(-1 * var(--spacing-2))'}}
            />
          }
          startContent={
            <>
              <TopNavItem label="Secrets" href="#secrets" isSelected={view === 'secrets'}>
                <HStack gap={2} vAlign="center">
                  Secrets
                  {conflicts > 0 && <Badge variant="warning" label={conflicts} />}
                </HStack>
              </TopNavItem>
              <TopNavItem label="Audit log" href="#log" isSelected={view === 'log'} />
            </>
          }
          endContent={<Button label="Sync" onClick={() => setSyncOpen(true)} />}
        />
      }
      banner={<Notice status={status} onStart={reload} error={listError} />}>
      {view === 'secrets' && (
        <Secrets
          items={items}
          logStart={logStart}
          isLocked={isLocked}
          host={status.host}
          show={show}
          setShow={setShow}
          drafts={drafts}
          setDraft={setDraft}
          reload={reload}
          fail={fail}
        />
      )}
      {view === 'log' && <AuditLog fail={fail} />}
      <SyncDialog
        isOpen={syncOpen}
        onOpenChange={setSyncOpen}
        onSettle={() => {
          setShow('conflict');
          location.hash = '#secrets';
        }}
        status={status}
        reload={reload}
        fail={fail}
      />
    </AppShell>
  );
}

function Notice({status, onStart, error}: {status: Status; onStart: () => Promise<void>; error: string}) {
  if (!status.running) {
    return (
      <Banner
        container="section"
        status="warning"
        title="The sec daemon is not running"
        endContent={<Button label="Start it" size="sm" clickAction={onStart} />}
      />
    );
  }
  if (status.locked) {
    return (
      <Banner
        container="section"
        status="warning"
        title="sec is locked"
        description={
          <Text color="inherit">
            Run <Code>sec unlock</Code> in a terminal. This page notices by itself.
          </Text>
        }
      />
    );
  }
  if (error) {
    return <Banner container="section" status="error" title={error} />;
  }
  if (status.problems.length > 0) {
    return (
      <Banner
        container="section"
        status="error"
        title={`${status.problems.length === 1 ? 'A file' : `${status.problems.length} files`} in the store cannot be read`}
        description={
          <Text color="inherit">
            Run <Code>sec status</Code> in a terminal for details.
          </Text>
        }
      />
    );
  }
  return null;
}
