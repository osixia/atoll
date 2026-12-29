import { type ReactNode, useId } from 'react';
import { type LucideIcon } from 'lucide-react';
import { Card, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { cn } from '@/lib/utils';

// An icon in a gradient of the violet of the actions, once over the whole
// drawing, from its top left to its bottom right, not over each stroke. It
// plays its cartoon in a parent marked data-icon-motion (styles.css), not cut
// at its own frame when it leaves it.
export function GradientIcon({icon: Icon, className}: {icon: LucideIcon; className?: string}) {
  const id = useId();
  return <Icon aria-hidden="true" className={cn('osixia-atoll-motion-icon overflow-visible', className)} strokeWidth={1.5} stroke={`url(#${id})`}>
    <defs><linearGradient id={id} gradientUnits="userSpaceOnUse" x1="2" y1="2" x2="22" y2="22">
      <stop offset="0" style={{stopColor: 'var(--color-violet-400)'}}/><stop offset=".5" style={{stopColor: 'var(--primary)'}}/><stop offset="1" style={{stopColor: 'var(--color-indigo-700)'}}/>
    </linearGradient></defs>
  </Icon>;
}

// A white icon on a full disc, of the same violet.
export function GradientDisc({icon: Icon, className}: {icon: LucideIcon; className?: string}) {
  return <span aria-hidden="true" className={cn('flex size-8 shrink-0 items-center justify-center rounded-full bg-linear-135 from-violet-400 via-primary to-indigo-700 text-white [&_svg]:size-4', className)}><Icon/></span>;
}

// A card with its title and a few words, and large in its background,
// bottom right, a little cut by its edge, lightly violet, an icon: the
// pages of the settings, and what the first start tells. The icon plays
// its cartoon of the menu (styles.css) when its card is hovered or focused,
// in a parent marked data-icon-motion. On the screens of the start and the
// settings, the icon takes a gradient of the violet of the actions, as the icons of the
// cards of the installation (install-page.tsx, CardIcon), once over the
// whole drawing, from its top left to its bottom right, not over each stroke.
export function IconCard({icon: Icon, title, children, className, gradient = false}: {icon?: LucideIcon; title: ReactNode; children?: ReactNode; className?: string; gradient?: boolean}) {
  return <Card className={cn('relative isolate h-full min-h-32 overflow-hidden', className)}>
    {Icon && <span aria-hidden="true" className={cn('pointer-events-none absolute -right-3 -bottom-4 -z-10', gradient ? 'opacity-40 dark:opacity-45' : 'text-primary opacity-15 dark:opacity-20')}>
      {gradient
        ? <GradientIcon icon={Icon} className="size-28"/>
        : <Icon className="osixia-atoll-motion-icon size-28" strokeWidth={1.5}/>}
    </span>}
    <CardHeader className="pr-16">
      <CardTitle>{title}</CardTitle>
      {children && <CardDescription>{children}</CardDescription>}
    </CardHeader>
  </Card>;
}
