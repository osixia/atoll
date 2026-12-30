import { CircleHelp } from 'lucide-react';
import { api, type Panel, type State } from '@/bridge';
import { MiniView } from '@/components/mini-view';
import { Button } from '@/components/ui/button';
import { ComputerFacts, StateBanner, SupportCard, useReport } from '@/components/about';
import { AssistanceRequest, canAskAssistance } from '@/components/organization-assistance';
import { organizationNotice, OrganizationLinkSection } from '@/components/organization-link';
import { OrganizationVisibility } from '@/components/organization-visibility';
import { pageIcons } from '@/components/page-icons';
import { Tile, tileClass, tileGrid } from '@/components/page-tile';
import { SettingsLabel } from '@/components/settings-group';
import { cn } from '@/lib/utils';

type Run = (action: () => Promise<void>, options?: {free?: boolean}) => Promise<void>;

// The page « À propos », in tiles as « Cet ordinateur »: whether things go
// well, on the right, where « Mon espace » is on the left of that page, what a help desk asks and whom to call, at once; the keyboard
// shortcuts, the frequent questions, answered here, without network, the
// organisation and the details in pages of their own. Nothing is copied: the clipboard of
// this computer reaches no islet.
export function AboutPage({state, busy, run, navigate}: {state: State; busy: boolean; run: Run; navigate(panel: Panel): void}) {
  const {report, failed} = useReport();
  const organization = !!state.organizationLink || state.organizationSees === 'state';
  const assistance = !!state.organization?.support || canAskAssistance(state);
  return <div className={tileGrid}>
    <StateBanner state={state} report={report} failed={failed} busy={busy} run={run} navigate={navigate} className="sm:row-span-2 lg:col-start-4 lg:row-start-1"/>
    <Tile panel="shortcuts" icon={pageIcons.shortcuts} navigate={navigate}>Les touches d’Osixia Atoll et du lecteur d’écran</Tile>
    <Tile panel="questions" icon={pageIcons.questions} navigate={navigate} className={organization ? undefined : 'lg:col-span-2'}>Fichiers, clés USB, Wi-Fi…</Tile>
    {organization && <Tile panel="exchanges" icon={pageIcons.exchanges} notice={organizationNotice(state)} navigate={navigate}>Les échanges avec elle et ce qu’elle voit</Tile>}
    <div className={cn('sm:col-span-2', !assistance && 'lg:col-span-3')}><ComputerFacts state={state} report={report}/></div>
    {assistance && <section aria-label="Votre assistance" className={cn(tileClass, 'grid content-start gap-4')}>
      <h2 className="text-lg font-semibold tracking-tight">Votre assistance</h2>
      <SupportCard state={state}/>
      <AssistanceRequest state={state} busy={busy}/>
    </section>}
  </div>;
}

// The page « Votre organisation » of « À propos »: the exchanges with it and
// what it sees of this computer.
export function ExchangesPage({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  if (!state.organizationLink && state.organizationSees !== 'state') return <p className="text-sm text-muted-foreground">Aucune organisation ne gère cet ordinateur.</p>;
  return <div className="grid items-start gap-x-10 gap-y-8 lg:grid-cols-2">
    <OrganizationLinkSection state={state} busy={busy} run={run}/>
    <OrganizationVisibility state={state}/>
  </div>;
}

// The compact « À propos », from the « i » of the Control centre: whether
// things go well, whom to call, what they ask; the page, by its arrows or the
// button at the end, for the frequent questions and the details.
export function MiniAbout({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  const {report, failed} = useReport();
  return <MiniView title="À propos" page="about">
    <StateBanner state={state} report={report} failed={failed} busy={busy} run={run}/>
    {state.organization?.support && <section className="grid gap-2" aria-label="Votre assistance">
      <SettingsLabel>Votre assistance</SettingsLabel>
      <SupportCard state={state} compact/>
    </section>}
    <ComputerFacts state={state} report={report}/>
    <Button variant="ghost" className="justify-self-start" onClick={() => void api().Expand('about')}><CircleHelp/>Questions fréquentes et détails</Button>
  </MiniView>;
}
