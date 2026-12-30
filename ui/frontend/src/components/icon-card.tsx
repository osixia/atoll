import { type ReactNode, useId } from 'react';
import { type LucideIcon } from 'lucide-react';
import { Card, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { cn } from '@/lib/utils';

// An icon in a gradient of the violet of the actions, once over the whole
// drawing, from its top left to its bottom right, not over each stroke. It
// plays its cartoon in a parent marked data-icon-motion (styles.css), not cut
// at its own frame when it leaves it. With a colour, that of an islet, the
// gradient is of it instead.
export function GradientIcon({icon: Icon, color, className}: {icon: LucideIcon; color?: string; className?: string}) {
  const id = useId();
  const [from, middle, to] = color
    ? [`color-mix(in oklab, ${color} 70%, white)`, color, `color-mix(in oklab, ${color} 75%, black)`]
    : ['var(--color-violet-400)', 'var(--primary)', 'var(--color-indigo-700)'];
  return <Icon aria-hidden="true" className={cn('osixia-atoll-motion-icon overflow-visible', className)} strokeWidth={1.5} stroke={`url(#${id})`}>
    <defs><linearGradient id={id} gradientUnits="userSpaceOnUse" x1="2" y1="2" x2="22" y2="22">
      <stop offset="0" style={{stopColor: from}}/><stop offset=".5" style={{stopColor: middle}}/><stop offset="1" style={{stopColor: to}}/>
    </linearGradient></defs>
  </Icon>;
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
