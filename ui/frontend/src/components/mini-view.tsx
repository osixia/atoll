import { useId, type ReactNode } from 'react';
import { Maximize2 } from 'lucide-react';
import { api, type EnvironmentStatus, type Panel } from '@/bridge';
import { EnvironmentIcon } from '@/components/environment-label';
import { Hint } from '@/components/hint';
import { Button } from '@/components/ui/button';
import { ScrollArea } from '@/components/ui/scroll-area';
import { Separator } from '@/components/ui/separator';
import { cn } from '@/lib/utils';

// The keys of the views, said by the screen reader as a compact view opens,
// the first times only (lib/screen-reader).
const viewHint = 'Alt 1 : Afficher, Alt 2 : centre de contrôle, Alt 3 : Osixia Atoll en grand.';

// The frame of every compact view, in the shape of the pages of the full
// window: its title, its switch, the islet it is about, its own controls (a
// new search), and always last, at the same place, the arrows that open its
// page (page); below, groups of rows (SettingsGroup) that scroll when they
// do not fit. The window fits its content (contentHeight, App.tsx): the
// scrolled area stays the last child of main.
// back, before the title, goes back to the view this one came from. toggle,
// right after the title, turns on and off what the whole view is about (the
// Wi-Fi, the network ports), apart from the buttons on the right.
export function MiniView({title, toggle, islet, actions, last, page, label, back, children}: {
  title: ReactNode; toggle?: ReactNode; islet?: Pick<EnvironmentStatus, 'id' | 'name' | 'color' | 'icon'>; actions?: ReactNode; last?: ReactNode; page?: Panel; label?: string; back?: ReactNode; children: ReactNode;
}) {
  const titleId = useId();
  // Named by its title, said by the screen reader as the focus enters it,
  // with the keys of the views the first times (viewHint).
  return <main className="flex h-dvh flex-col gap-3 p-4" aria-label={label} aria-labelledby={label ? undefined : titleId} data-reader-hint={viewHint}>
    <header className="flex min-h-8 items-center gap-2">
      {back}
      {/* A title in words is cut when too long; a composed title, as in the
          Control centre, cuts its name itself. */}
      <h1 id={titleId} className={cn('min-w-0 font-semibold', typeof title === 'string' && 'truncate')}>{title}</h1>
      {toggle}
      {/* The islet the view is about, on the right, set apart from the
          controls that follow it: it tells the settings of the islet from
          those of the whole computer (Wi-Fi, Câble, Énergie), which name
          none. */}
      {islet && <>
        <IsletLabel islet={islet} className="ml-auto"/>
        {(actions || page || last) && <Separator orientation="vertical" className="data-[orientation=vertical]:h-4"/>}
      </>}
      <div className={cn('flex shrink-0 items-center gap-1.5', !islet && 'ml-auto')}>
        {actions}
        {page && <Hint label="Ouvrir la page complète"><Button variant="ghost" size="icon-sm" aria-label="Ouvrir la page complète" onClick={() => void api().Expand(page)}><Maximize2/></Button></Hint>}
        {/* After the arrows, at the very right: turning off or locking. */}
        {last}
      </div>
    </header>
    {/* The same margin on both sides, the scrollbar in the right one, against
        the edge of the window. Wider than its content by 8 px on the left:
        what is moved left by its padding to line up, as a title that
        is a button, keeps its hover shape whole instead of being cut. */}
    <ScrollArea className="-mr-4 -ml-2 min-h-0 flex-1">
      <div className="grid gap-3 pr-4 pl-2">{children}</div>
    </ScrollArea>
  </main>;
}

// A part of a compact view: its small title, as above a group of the full
// window, a control of the whole part on the right (a switch), then its
// groups.
export function MiniSection({title, action, children}: {title?: ReactNode; action?: ReactNode; children: ReactNode}) {
  return <section className="grid gap-2" aria-label={typeof title === 'string' ? title : undefined}>
    {(title || action) && <div className="flex min-h-6 items-center gap-2 px-1">
      {title && <h2 className="flex min-w-0 items-center gap-2 text-[13px] font-semibold text-muted-foreground">{title}</h2>}
      {action && <div className="ml-auto flex shrink-0 items-center gap-2">{action}</div>}
    </div>}
    {children}
  </section>;
}

// The islet a compact view is about, beside its title: its icon in its
// colour, without background, then its name in grey, at the size of the
// title.
export function IsletLabel({islet, className}: {islet: Pick<EnvironmentStatus, 'id' | 'name' | 'color' | 'icon'>; className?: string}) {
  return <span className={cn('inline-flex min-w-0 items-center gap-2 text-base font-semibold text-muted-foreground', className)}>
    <EnvironmentIcon environment={islet} className="size-5"/><span className="truncate">{islet.name}</span>
  </span>;
}
