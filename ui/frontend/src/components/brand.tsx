import { OsixiaAtollLogo } from '@/components/osixia-atoll-logo';

// Osixia Atoll, or, on a computer an organisation manages, its logo and
// its name, Osixia Atoll under it, more discreet: at the top of the menu
// of the window, at the first start as after, and of the start screens.
export function Brand({organization}: {organization?: {name: string; logo?: string} | null}) {
  return <div className="flex min-w-0 flex-1 items-center gap-2.5 text-left">
    {organization?.logo
      ? <img src={organization.logo} alt="" className="size-8 shrink-0 rounded-lg object-contain"/>
      : <div className="flex size-8 shrink-0 items-center justify-center rounded-lg bg-sidebar-primary text-sidebar-primary-foreground"><OsixiaAtollLogo className="osixia-atoll-logo size-5"/></div>}
    {organization
      ? <span className="grid min-w-0 leading-tight">
        <span className="truncate text-base font-semibold">{organization.name}</span>
        <span className="truncate text-xs opacity-75">avec Osixia Atoll</span>
      </span>
      : <span className="ml-0.5 truncate text-base font-semibold">Osixia Atoll</span>}
  </div>;
}
