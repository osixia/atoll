import type { Panel, State } from '@/bridge';
import { AdministrationTab, administrationTabs } from '@/components/pages/administration';
import { PageTabs, type PageTab } from '@/components/page-tabs';
import { ProtectionPage } from '@/components/pages/protection';
import { SharingPage } from '@/components/pages/sharing';
import { administrationShown } from '@/lib/admin';
import { administrationPanels } from '@/navigation';

type Run = (action: () => Promise<void>) => Promise<void>;

// The tabs of the advanced settings, each its own panel.
export const advancedTabs: PageTab[] = [
  {panel: 'protection', label: 'Protection'},
  {panel: 'sharing', label: 'Partages'},
];

// What one sets once and seldom touches again, apart from the settings of
// every day, which « Cet ordinateur » gathers, and from what is the
// person's, in « Mon espace »: who holds each function, and what the islets
// may send each other; then, while the administrator mode is open, what
// belongs to the organisation and to the computer, the tabs of the
// administration.
export function AdvancedPage({panel, state, busy, run, navigate}: {
  panel: Panel; state: State; busy: boolean; run: Run; navigate(panel: Panel): void;
}) {
  // Sharing between islets needs two of them, as before.
  const tabs = [...advancedTabs.filter(tab => tab.panel !== 'sharing' || state.environments.length > 1),
    ...(administrationShown(state) ? administrationTabs : [])];
  return <PageTabs tabs={tabs} panel={panel} navigate={navigate} label="Pages des paramètres avancés">
    {panel === 'protection' && <ProtectionPage state={state} busy={busy} run={run}/>}
    {panel === 'sharing' && <SharingPage state={state} busy={busy} run={run}/>}
    {administrationPanels.includes(panel) && <AdministrationTab panel={panel} state={state} busy={busy} run={run}/>}
  </PageTabs>;
}
