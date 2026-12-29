import { OsixiaAtollLogo } from '@/components/osixia-atoll-logo';
import { cn } from '@/lib/utils';

// Osixia Atoll, or, on a computer an organisation manages, its logo and
// its name, Osixia Atoll under it, more discreet: at the top of the menu
// of the window, at the first start as after, and of the start screens.
// administrator: on the violet of the administrator mode open (PersonMenu),
// « Administrateur » under the name, the violet logo on white.
export function Brand({organization, administrator = false}: {organization?: {name: string; logo?: string} | null; administrator?: boolean}) {
  const under = administrator ? 'Administrateur' : organization ? 'avec Osixia Atoll' : '';
  return <div className="flex min-w-0 flex-1 items-center gap-2.5 text-left">
    {organization?.logo
      ? <img src={organization.logo} alt="" className="size-8 shrink-0 rounded-lg object-contain"/>
      : <div className={cn('flex size-8 shrink-0 items-center justify-center rounded-lg', administrator ? 'bg-white text-primary' : 'bg-sidebar-primary text-sidebar-primary-foreground')}><OsixiaAtollLogo className="osixia-atoll-logo size-5"/></div>}
    {under
      ? <span className="grid min-w-0 leading-tight">
        <span className="truncate text-base font-semibold">{organization?.name ?? 'Osixia Atoll'}</span>
        <span className="truncate text-xs font-normal opacity-75">{under}</span>
      </span>
      : <span className="ml-0.5 truncate text-base font-semibold">Osixia Atoll</span>}
  </div>;
}
