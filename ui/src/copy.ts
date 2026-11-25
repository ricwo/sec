import {api} from './api';
import {useNotify} from './notify';

// useCopy copies a value to the clipboard. sec does it; the value never reaches
// this page.
export function useCopy(fail: (err: unknown) => string) {
  const {done, failed} = useNotify(fail);
  return async (name: string) => {
    try {
      const c = await api.copy(name);
      const managers = c.concealed ? '' : ' Clipboard managers may keep a copy.';
      done(`Copied ${name}. It leaves the clipboard in ${c.clear_after} seconds.${managers}`);
    } catch (err) {
      failed(err);
    }
  };
}
