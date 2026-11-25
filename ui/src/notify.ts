import {useMemo} from 'react';
import {useToast} from '@astryxdesign/core/Toast';

// useNotify tells the user how an action went. Each message replaces the last.
export function useNotify(fail: (err: unknown) => string) {
  const toast = useToast();
  return useMemo(
    () => ({
      done: (body: string) => void toast({body, uniqueID: 'action'}),
      failed: (err: unknown) => void toast({type: 'error', body: fail(err), uniqueID: 'action'}),
    }),
    [toast, fail],
  );
}
