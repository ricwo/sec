import type {CSSProperties, ReactNode} from 'react';
import {Card} from '@astryxdesign/core/Card';
import {Drawer} from '@astryxdesign/core/Drawer';
import {HStack} from '@astryxdesign/core/HStack';
import {Layout, LayoutContent, LayoutHeader} from '@astryxdesign/core/Layout';
import {useMediaQuery} from '@astryxdesign/core/hooks';

// The responsive contract of both views:
//   from 1200px  list and details side by side, the details always there
//   below        the list alone; details slide over it
// The workspace stops growing at maxWidth and stays in the middle, so that on a
// large monitor the details are next to what was clicked.
export const maxWidth = 1640;

// Soft light in the corners, in the theme's own pastels. Large screens show more
// of it around the workspace. It is fixed to the window, so that the parts of the
// page that paint it meet without a seam.
export const backdrop: CSSProperties = {
  backgroundAttachment: 'fixed',
  backgroundColor: 'var(--color-background-body)',
  backgroundImage: [
    'radial-gradient(60vw 70vh at 0% 100%, var(--color-background-pink), transparent 70%)',
    'radial-gradient(55vw 60vh at 100% 0%, var(--color-background-cyan), transparent 70%)',
    'radial-gradient(50vw 60vh at 100% 100%, var(--color-background-purple), transparent 70%)',
  ].join(', '),
};

export function useIsWide(): boolean {
  return useMediaQuery('(min-width: 1200px)');
}

// contentLine keeps the page header on the workspace's edges.
export const contentLine: CSSProperties = {
  paddingInline: `max(var(--spacing-4), calc((100% - ${maxWidth}px) / 2))`,
};

export function Workspace({
  label,
  header,
  list,
  details,
  detailsLabel,
  isOpen,
  onClose,
}: {
  label: string;
  header: ReactNode;
  list: ReactNode;
  details: ReactNode;
  detailsLabel: string;
  isOpen: boolean; // the details show something the user chose
  onClose: () => void;
}) {
  const isWide = useIsWide();
  return (
    <HStack
      gap={3}
      vAlign="stretch"
      style={{...backdrop, ...contentLine, height: '100%', paddingBlockEnd: 'var(--spacing-4)', boxSizing: 'border-box'}}>
      <Card padding={0} elevation="low" height="100%" style={{flex: 1, minWidth: 0, overflow: 'hidden'}}>
        <Layout
          height="fill"
          header={
            <LayoutHeader hasDivider padding={3}>
              {header}
            </LayoutHeader>
          }
          content={
            <LayoutContent padding={0} label={label}>
              {list}
            </LayoutContent>
          }
        />
      </Card>
      {isWide ? (
        <Card
          padding={0}
          elevation="low"
          height="100%"
          style={{flex: 'none', width: 'clamp(400px, 30%, 500px)', overflow: 'hidden'}}>
          <Layout
            height="fill"
            content={
              <LayoutContent padding={4} label={detailsLabel}>
                {details}
              </LayoutContent>
            }
          />
        </Card>
      ) : (
        <Drawer isOpen={isOpen} onOpenChange={open => !open && onClose()} label={detailsLabel} width={460}>
          {isOpen && details}
        </Drawer>
      )}
    </HStack>
  );
}
