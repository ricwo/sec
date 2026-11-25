import {useEffect, useState} from 'react';
import {Heading, Text} from '@astryxdesign/core/Text';
import {HStack} from '@astryxdesign/core/HStack';
import {Kbd} from '@astryxdesign/core/Kbd';
import {List, ListItem} from '@astryxdesign/core/List';
import {StackItem} from '@astryxdesign/core/Stack';
import {VStack} from '@astryxdesign/core/VStack';
import {api, type LogEvent} from './api';
import {Ago} from './Ago';
import {OutcomeToken} from './tokens';
import {capitalize, opLabel, whoLabel} from './words';

export type Task = {label: string; description: string; count: number; onClick: () => void};

// Overview fills the details pane while no secret is selected.
export function Overview({
  total,
  sections,
  tasks,
  onOpen,
  fail,
}: {
  total: number;
  sections: number;
  tasks: Task[];
  onOpen: (name: string) => void;
  fail: (err: unknown) => string;
}) {
  const [events, setEvents] = useState<LogEvent[]>([]);
  useEffect(() => {
    api
      .log({limit: 8})
      .then(l => setEvents(l.events))
      .catch(fail);
  }, [fail, total]);

  return (
    <VStack gap={6}>
      <VStack gap={0}>
        <Text type="display-2">{total === 1 ? '1 secret' : `${total} secrets`}</Text>
        <Text color="secondary">{sections === 1 ? 'in 1 section' : `in ${sections} sections`}</Text>
      </VStack>

      {tasks.length > 0 && (
        <VStack gap={2}>
          <Heading level={3} accessibilityLevel={2}>
            To look at
          </Heading>
          <List edge="outset" density="compact">
            {tasks.map(t => (
              <ListItem
                key={t.label}
                label={t.label}
                description={t.description}
                onClick={t.onClick}
                endContent={
                  <Text type="large" hasTabularNumbers>
                    {t.count}
                  </Text>
                }
              />
            ))}
          </List>
        </VStack>
      )}

      {events.length > 0 && (
        <VStack gap={2}>
          <Heading level={3} accessibilityLevel={2}>
            Uses and changes
          </Heading>
          <List edge="outset" density="compact">
            {events.map(e => (
              <ListItem
                key={e.seq}
                label={<Text type="code" size="sm" maxLines={1}>{e.key || capitalize(opLabel(e))}</Text>}
                description={`${whoLabel(e)}, ${opLabel(e)}`}
                onClick={e.key ? () => onOpen(e.key!) : undefined}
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
      )}

      <HStack gap={2} vAlign="center">
        <Kbd keys="mod+k" />
        <Text type="supporting" color="secondary">
          search
        </Text>
        <Kbd keys="up" />
        <Kbd keys="down" />
        <Text type="supporting" color="secondary">
          move
        </Text>
        <Kbd keys="escape" />
        <StackItem size="fill">
          <Text type="supporting" color="secondary">
            back here
          </Text>
        </StackItem>
      </HStack>
    </VStack>
  );
}
