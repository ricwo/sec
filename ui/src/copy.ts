import {useToast} from '@astryxdesign/core/Toast';
import {api} from './api';

// useCopy copies a value to the clipboard. sec does it; the value never reaches
// this page.
export function useCopy(fail: (err: unknown) => string) {
  const toast = useToast();
  return async (name: string) => {
    try {
      const c = await api.copy(name);
      const managers = c.concealed ? '' : ' Clipboard managers may keep a copy.';
      toast({body: `Copied ${name}. It leaves the clipboard in ${c.clear_after} seconds.${managers}`, uniqueID: 'action'});
    } catch (err) {
      toast({type: 'error', body: fail(err), uniqueID: 'action'});
    }
  };
}
