import {Timestamp} from '@astryxdesign/core/Timestamp';

// Ago is how every time is shown, except in the audit log, which needs the clock.
export function Ago({time}: {time: string}) {
  return <Timestamp value={time} format="relative_short" size="sm" />;
}
