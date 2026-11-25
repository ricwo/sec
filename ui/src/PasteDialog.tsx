import {useCallback, useEffect, useState} from 'react';
import {Banner} from '@astryxdesign/core/Banner';
import {Button} from '@astryxdesign/core/Button';
import {Dialog, DialogHeader} from '@astryxdesign/core/Dialog';
import {FormLayout} from '@astryxdesign/core/FormLayout';
import {HStack} from '@astryxdesign/core/HStack';
import {Layout, LayoutContent, LayoutFooter} from '@astryxdesign/core/Layout';
import {Text} from '@astryxdesign/core/Text';
import {TextArea} from '@astryxdesign/core/TextArea';
import {TextInput} from '@astryxdesign/core/TextInput';
import {VStack} from '@astryxdesign/core/VStack';
import {useToast} from '@astryxdesign/core/Toast';
import {api, message, type Clip} from './api';

const validName = /^[A-Za-z_][A-Za-z0-9_]*$/;

// PasteDialog stores what is on the clipboard: as a new secret, or as a new
// value for the secret named by replace. The value goes from the clipboard to
// sec without passing through this page, which only learns how long it is.
export function PasteDialog({
  isOpen,
  onOpenChange,
  replace,
  sections = [],
  taken = [],
  fail,
  onStored,
}: {
  isOpen: boolean;
  onOpenChange: (isOpen: boolean) => void;
  replace?: string;
  sections?: string[];
  taken?: string[];
  fail: (err: unknown) => string;
  onStored: (name: string) => Promise<void>;
}) {
  return (
    <Dialog isOpen={isOpen} onOpenChange={onOpenChange} width={460} purpose="form">
      {isOpen && (
        <PasteForm
          replace={replace}
          sections={sections}
          taken={taken}
          fail={fail}
          onStored={onStored}
          onClose={() => onOpenChange(false)}
        />
      )}
    </Dialog>
  );
}

function PasteForm({
  replace,
  sections,
  taken,
  fail,
  onStored,
  onClose,
}: {
  replace?: string;
  sections: string[];
  taken: string[];
  fail: (err: unknown) => string;
  onStored: (name: string) => Promise<void>;
  onClose: () => void;
}) {
  const [name, setName] = useState(replace ?? '');
  const [section, setSection] = useState('');
  const [note, setNote] = useState('');
  const [clip, setClip] = useState<Clip>();
  const [clipError, setClipError] = useState('');
  const [error, setError] = useState('');
  const toast = useToast();

  const look = useCallback(async () => {
    try {
      setClip(await api.clipboard());
      setClipError('');
    } catch (err) {
      setClip(undefined);
      setClipError(message(err));
    }
  }, []);
  // The user comes back here after copying the key somewhere else.
  useEffect(() => {
    void look();
    addEventListener('focus', look);
    return () => removeEventListener('focus', look);
  }, [look]);

  const nameProblem =
    replace || name === ''
      ? ''
      : !validName.test(name)
        ? 'Use letters, digits and _, starting with a letter or _.'
        : taken.some(t => t.toLowerCase() === name.toLowerCase())
          ? 'There is a secret with this name already.'
          : '';
  const canStore = !!clip && name !== '' && !nameProblem;

  const store = async () => {
    if (!clip || !canStore) {
      return;
    }
    try {
      await api.paste(name, clip.chars, replace ? {replace: true} : {note, section});
    } catch (err) {
      setError(fail(err));
      void look();
      return;
    }
    toast({body: replace ? `${name} has a new value.` : `Added ${name}.`, uniqueID: 'action'});
    onClose();
    await onStored(name);
  };

  return (
    <Layout
      height="auto"
      header={
        <DialogHeader
          title={replace ? 'Replace value' : 'Add secret'}
          subtitle={replace ? `${replace}. The old value stays in its history.` : undefined}
          onOpenChange={onClose}
        />
      }
      content={
        <LayoutContent>
          <VStack gap={4}>
            {error && <Banner status="error" title={error} />}
            {clip ? (
              <Banner
                status={clip.lines > 1 ? 'warning' : 'success'}
                title={`The clipboard holds ${clip.chars} characters${clip.lines > 1 ? ` on ${clip.lines} lines` : ''}`}
                description="sec stores it directly. It is never shown here."
              />
            ) : (
              <Banner
                status="info"
                title={clipError ? 'Copy the value first' : 'Looking at the clipboard'}
                description={clipError || undefined}
              />
            )}
            {!replace && (
              <FormLayout>
                <TextInput
                  label="Name"
                  value={name}
                  onChange={v => setName(v.trim())}
                  placeholder="VENDOR_API_KEY"
                  status={nameProblem ? {type: 'error', message: nameProblem} : undefined}
                  hasAutoFocus
                  autoComplete="off"
                  autoCapitalize="characters"
                  hasSpellCheck={false}
                  onEnter={() => void store()}
                />
                <TextInput
                  label="Section"
                  isOptional
                  value={section}
                  onChange={setSection}
                  placeholder={sections.slice(0, 3).join(', ') || 'openai'}
                  description="Left empty, the first word of the name is used."
                  autoComplete="off"
                />
                <TextArea
                  label="Note"
                  isOptional
                  value={note}
                  onChange={setNote}
                  rows={2}
                  placeholder="What it is for, when it expires, where else it is used"
                />
              </FormLayout>
            )}
            {replace && (
              <Text color="secondary">Copy the new value, come back here, and check that the length is right.</Text>
            )}
          </VStack>
        </LayoutContent>
      }
      footer={
        <LayoutFooter>
          <HStack gap={2} hAlign="end">
            <Button label="Cancel" variant="ghost" onClick={onClose} />
            <Button
              label={replace ? 'Replace from clipboard' : 'Add from clipboard'}
              variant="primary"
              isDisabled={!canStore}
              clickAction={store}
            />
          </HStack>
        </LayoutFooter>
      }
    />
  );
}
