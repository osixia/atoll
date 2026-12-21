import type { Panel, State } from '@/bridge';
import { AdministrationTab, administrationTabs } from '@/components/pages/administration';
import { HomeCardsChoice } from '@/components/home-cards-choice';
import { PageTabs, type PageTab } from '@/components/page-tabs';
import { BackgroundSection, WavesSection } from '@/components/pages/appearance';
import { ProtectionPage } from '@/components/pages/protection';
import { SharingPage } from '@/components/pages/sharing';
import { administrationShown } from '@/lib/admin';
import { administrationPanels } from '@/navigation';

type Run = (action: () => Promise<void>) => Promise<void>;

// The tabs of the advanced settings, each its own panel.
export const advancedTabs: PageTab[] = [
  {panel: 'protection', label: 'Protection'},
  {panel: 'sharing', label: 'Partages'},
  {panel: 'appearance', label: 'Apparence'},
];

// What one sets once and seldom touches again, apart from the settings of
// every day, which the page Réglages gathers: who holds each function, what
// the islets may send each other, and the appearance; then, while the
// administrator mode is open, what belongs to the organisation and to the
// computer, the tabs of the administration. The appearance is the choice of
// each person, never reserved to the administrator: only fixed when the
// policy imposes it.
export function AdvancedPage({panel, state, busy, run, navigate}: {
  panel: Panel; state: State; busy: boolean; run: Run; navigate(panel: Panel): void;
}) {
  // Sharing between islets needs two of them, as before.
  const tabs = [...advancedTabs.filter(tab => tab.panel !== 'sharing' || state.environments.length > 1),
    ...(administrationShown(state) ? administrationTabs : [])];
  return <PageTabs tabs={tabs} panel={panel} navigate={navigate} label="Pages des paramètres avancés">
    {panel === 'protection' && <ProtectionPage state={state} busy={busy} run={run}/>}
    {panel === 'sharing' && <SharingPage state={state} busy={busy} run={run}/>}
    {panel === 'appearance' && <div className="grid items-start gap-x-6 gap-y-8 lg:grid-cols-2">
      <BackgroundSection state={state} busy={busy} run={run}/>
      <WavesSection state={state} busy={busy} run={run}/>
      <HomeCardsChoice state={state} busy={busy} run={run}/>
    </div>}
    {administrationPanels.includes(panel) && <AdministrationTab panel={panel} state={state} busy={busy} run={run}/>}
  </PageTabs>;
}
