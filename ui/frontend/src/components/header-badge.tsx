import type { ReactNode } from 'react';
import { Button } from '@/components/ui/button';
import { cn } from '@/lib/utils';

// A badge of the bars, in the header of the full window, drawn as in the
// bars (osixia-atoll-bar, Label): a pill, violet with a dot when it waits
// for the person, outlined and neutral otherwise. A click does what the
// badge of the bars does.
export function HeaderBadge({label, attention = false, icon, children, onClick}: {label?: string; attention?: boolean; icon?: ReactNode; children: ReactNode; onClick(): void}) {
  return <Button variant="ghost" size="sm" aria-label={label} onClick={onClick}
    className={cn('h-7 gap-1.5 rounded-full border px-2.5 text-xs font-normal has-[>svg]:px-2.5 [&_svg:not([class*=size-])]:size-3.5', attention ? 'border-primary' : 'border-foreground/25')}>
    {attention && <span className="size-1.5 shrink-0 rounded-full bg-primary"/>}
    {icon}<span className="whitespace-nowrap">{children}</span>
  </Button>;
}
