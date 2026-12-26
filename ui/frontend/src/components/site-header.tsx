import { administrationShown } from '@/lib/admin';
import { Fragment, useEffect } from 'react';
import { Bluetooth, TriangleAlert, X } from 'lucide-react';
import { PersonMenu } from '@/components/person-menu';
import { AccessibilityMenu } from '@/components/accessibility-card';
import { api, type Panel, type State } from '@/bridge';
import { HeaderBadge } from '@/components/header-badge';
import { returningWords } from '@/components/inputs-returning';
import { pageTitle, showArchipelago, tabOf, tabs, trail, type Tab } from '@/navigation';
import { Breadcrumb, BreadcrumbItem, BreadcrumbLink, BreadcrumbList, BreadcrumbPage, BreadcrumbSeparator } from '@/components/ui/breadcrumb';
import { Button } from '@/components/ui/button';
import { Tabs, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Brand } from '@/components/brand';
import { Separator } from '@/components/ui/separator';
import { usePersonName } from '@/lib/account-name';
import { headerLeave } from '@/components/header-buttons';


// The full interface takes its screen under the bar, the other screens and
// the bars veiled: its header closes it, as does Escape outside a dialog.
// Osixia Atoll, or the organisation, and the person on the left; the three tabs in the
// middle, always in the same place; on the right, the reduced protection
// a reminder of the bars, the accessibility and
// closing, as « Éteindre » on the screen of the start; nothing
// hidden behind a « ⋯ ». What waits for the person (a device, a network to
// sign in to) waits in the bars, which the window veils: a keyboard that
// waits shows its own question over everything (KeyboardWaitingCorner).
export function SiteHeader({panel, navigate, state, busy, run}: {
  panel: Panel; navigate(panel: Panel, keyboard?: boolean): void; state?: State | null; busy: boolean; run(action: () => Promise<void>): Promise<void>;
}) {
  const close = () => void api().Close().catch(() => {});
  const name = usePersonName(state ?? null);
  // The first person of our ISO has no name until the administrator gives
  // one: without this button, nothing would lead to the administrator mode.
  const person = name || (state?.personsAddable && (state.admin?.available || state.vault?.exists) ? 'Mon compte' : '');
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !e.defaultPrevented && !document.querySelector('[role="dialog"], [role="alertdialog"]')) close();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);
  // Positioned, it shows above the waves, which cover the page behind it.
  return <header className="relative z-10 grid h-18 shrink-0 grid-cols-[1fr_auto_1fr] items-center gap-4 px-8">
    {/* The brand, then, as the bar after the organisation, the person
        whose space is open: the brand a mark, the tabs leading to the
        pages; the name its menu, the administrator mode and the code of
        unlocking (PersonMenu), « Mon compte » without a name. */}
    <div className="flex min-w-0 items-center gap-3">
      <div className="flex min-w-0 shrink"><Brand organization={state?.organization}/></div>
      {person && <>
        <Separator orientation="vertical" className="data-[orientation=vertical]:h-6"/>
        {state ? <PersonMenu state={state} busy={busy} run={run} person={person}/> : <span className="min-w-0 shrink-[2] truncate text-base text-muted-foreground">{person}</span>}
      </>}
    </div>
    {/* A click opens the first page of the tab, even from one of its own. */}
    <Tabs value={tabOf(panel)}>
      <TabsList className="h-11! rounded-full border border-foreground/15 bg-transparent p-1">
        {tabs.map((tab: Tab) => <TabsTrigger key={tab} value={tab} onClick={event => navigate(tab, event.detail === 0)}
          className="rounded-full px-5 text-[15px] data-[state=active]:bg-foreground/12 data-[state=active]:shadow-none dark:data-[state=active]:border-transparent dark:data-[state=active]:bg-foreground/12">{pageTitle(tab)}</TabsTrigger>)}
      </TabsList>
    </Tabs>
    <div className="flex min-w-0 items-center justify-end gap-2">
      {/* Badges of the bars, as reminders, from the same rules and in the
          same order, the anomaly then the reduced protection, the risk before
          a mode the person opened: each opens the page the badge of the bars
          opens. */}
      {state?.returning && (state.returning.late
        ? <HeaderBadge label={`${returningWords(state.returning)} · voir quoi faire`} icon={<Bluetooth/>} onClick={() => navigate('devices')}>{returningWords(state.returning)}</HeaderBadge>
        : <span role="status" className="flex items-center gap-1.5 px-2.5 text-xs whitespace-nowrap"><Bluetooth className="size-3.5"/>{returningWords(state.returning)}</span>)}
      {state?.problem?.bad && <HeaderBadge label="Anomalie · voir quoi faire" icon={<TriangleAlert className="text-destructive"/>} onClick={() => navigate('about')}>Anomalie</HeaderBadge>}
      {state?.reducedProtection && <HeaderBadge label="Protection réduite · voir pourquoi" icon={<TriangleAlert className="text-amber-600 dark:text-amber-400"/>} onClick={() => navigate(administrationShown(state) ? 'computer' : 'protection')}>Protection réduite</HeaderBadge>}
      {state && <AccessibilityMenu state={state} busy={busy} run={run}/>}
      {state && <Separator orientation="vertical" className="data-[orientation=vertical]:h-5"/>}
      {/* Closing in words, apart from the person: a cross alone said
          neither what it closed nor where it led. */}
      <Button variant="outline" className={headerLeave} onClick={close}><X/>Fermer</Button>
    </div>
  </header>;
}

// Above the title of a page that is not a tab, the way back to it: the
// archipelago of an islet, when there are several, before its name leads to
// the islets, at that archipelago.
export function PageTrail({panel, title, archipelago, navigate}: {panel: Panel; title?: string; archipelago?: {group: string; name: string}; navigate(panel: Panel): void}) {
  const path = trail(panel);
  if (path.length < 2) return null;
  return <Breadcrumb>
    <BreadcrumbList>
      {path.map((entry, index) => <Fragment key={entry}>
        {index > 0 && <BreadcrumbSeparator/>}
        {archipelago && index === 1 && <><BreadcrumbItem><BreadcrumbLink asChild><button type="button" onClick={() => showArchipelago(navigate, archipelago.group)}>{archipelago.name}</button></BreadcrumbLink></BreadcrumbItem><BreadcrumbSeparator/></>}
        <BreadcrumbItem>
          {index === path.length - 1
            ? <BreadcrumbPage>{pageTitle(entry) ?? title}</BreadcrumbPage>
            : <BreadcrumbLink asChild><button type="button" onClick={() => navigate(entry)}>{pageTitle(entry) ?? title}</button></BreadcrumbLink>}
        </BreadcrumbItem>
      </Fragment>)}
    </BreadcrumbList>
  </Breadcrumb>;
}
