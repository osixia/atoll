import { environmentIcon } from '@/lib/environment-icons';
import { onColor } from '@/lib/colors';
import { cn } from '@/lib/utils';

type Environment = {id: string; name: string; color: string; icon?: string};

export function EnvironmentIcon({environment, className}: {environment: Pick<Environment, 'id' | 'color' | 'icon'>; className?: string}) {
  const Icon = environmentIcon(environment.id, environment.icon);
  return <Icon className={cn('size-4 shrink-0', className)} style={{color: environment.color || undefined}} aria-hidden="true"/>;
}

// The icon of an islet on its colour, as on the cards of the home: a rounded
// square, sized by className (size-11 there), its icon a half of it.
export function IsletTile({environment, className, iconClassName}: {environment: Pick<Environment, 'id' | 'color' | 'icon'>; className?: string; iconClassName?: string}) {
  return <span aria-hidden className={cn('flex size-11 shrink-0 items-center justify-center rounded-xl', className)} style={{backgroundColor: environment.color}}>
    <EnvironmentIcon environment={{...environment, color: onColor(environment.color)}} className={cn('size-5', iconClassName)}/>
  </span>;
}

export function EnvironmentLabel({environment, className}: {environment: Environment; className?: string}) {
  return <span className={cn('inline-flex items-center gap-2', className)}><EnvironmentIcon environment={environment}/>{environment.name}</span>;
}

// A sentence of a compact window naming islets: each name, as a whole word,
// gets the icon of its islet in its colour just before it, kept on the same
// line. Only for sentences: titles keep the names alone.
export function IsletText({text, islets}: {text: string; islets: Environment[]}) {
  const named = islets.filter(e => e.name).sort((a, b) => b.name.length - a.name.length);
  if (!named.length) return <>{text}</>;
  const escape = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const pattern = new RegExp(`(?<![\\p{L}\\p{N}])(${named.map(e => escape(e.name)).join('|')})(?![\\p{L}\\p{N}])`, 'u');
  return <>{text.split(pattern).map((part, i) => {
    const islet = i % 2 ? named.find(e => e.name === part) : undefined;
    return islet
      ? <span key={i} className="whitespace-nowrap"><EnvironmentIcon environment={islet} className="mr-1 inline-block size-[1em] align-[-0.125em]"/>{part}</span>
      : part;
  })}</>;
}
