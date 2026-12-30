import { Check } from 'lucide-react';
import { useTabPill } from '@/components/tab-pill';
import { cn } from '@/lib/utils';

// The steps of the first start, the installation and the enrollment, in the
// capsule of the tabs of the full window (SiteHeader), at the same place:
// the one shown on a light ground, which slides as theirs, those done checked, those to come greyed.
// Unlike tabs, only a step already reached is gone back to (go); without go,
// they only say where the person is. On a narrow window, the step shown
// alone keeps its name, the others a check or their number.
export function Steps({names, at, reached = at, busy = false, go}: {names: string[]; at: number; reached?: number; busy?: boolean; go?: (to: number) => void}) {
  const wide = names.length > 3 ? 'hidden xl:inline' : 'hidden lg:inline';
  const narrow = names.length > 3 ? 'xl:hidden' : 'lg:hidden';
  const {list, pill} = useTabPill(String(at));
  return <nav aria-label="Étapes"><div ref={list} className="relative">
    {pill('rounded-full bg-foreground/12')}
    <ol className="flex h-11 items-center rounded-full border border-foreground/15 p-1 text-[15px] font-medium whitespace-nowrap">
      {names.map((name, i) => {
        const current = i === at, done = !current && i < reached;
        const label = `Étape ${i + 1} sur ${names.length} : ${name}${done ? ', faite' : ''}`;
        const look = cn('relative flex h-full items-center gap-1.5 rounded-full px-4', current ? 'text-foreground' : done ? 'text-foreground/80' : 'text-muted-foreground');
        const content = <>
          {done && <Check aria-hidden="true" className="size-4"/>}
          {!done && !current && <span aria-hidden="true" className={narrow}>{i + 1}</span>}
          <span aria-hidden="true" className={current ? undefined : wide}>{name}</span>
        </>;
        return <li key={name} className="h-full">
          {go
            ? <button type="button" data-state={current ? 'active' : 'inactive'} aria-label={label} aria-current={current ? 'step' : undefined} disabled={busy || i > reached} onClick={() => go(i)}
              className={cn(look, 'transition-colors outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:cursor-default', !current && 'enabled:hover:bg-foreground/6 enabled:hover:text-foreground')}>{content}</button>
            : <span data-state={current ? 'active' : 'inactive'} aria-current={current ? 'step' : undefined} className={look}><span className="sr-only">{label}</span>{content}</span>}
        </li>;
      })}
    </ol>
  </div></nav>;
}
