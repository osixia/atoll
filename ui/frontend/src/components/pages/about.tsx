import { Building2, CircleHelp } from 'lucide-react';
import { api, type Panel, type State } from '@/bridge';
import { MiniView } from '@/components/mini-view';
import { Button } from '@/components/ui/button';
import { ComputerFacts, Details, StateBanner, SupportCard, useReport } from '@/components/about';
import { AboutQuestions } from '@/components/about-questions';
import { OrganizationAssistanceSection } from '@/components/organization-assistance';
import { OrganizationLinkSection } from '@/components/organization-link';
import { OrganizationVisibility } from '@/components/organization-visibility';
import { SettingsGroup, SettingsLabel, SettingsSection } from '@/components/settings-group';
import { ShortcutsSection } from '@/components/shortcuts-card';

type Run = (action: () => Promise<void>, options?: {free?: boolean}) => Promise<void>;

// The page « À propos »: whether things go well across the page, then, on
// the left, whom to call, what they ask, the details, the exchanges with the
// organisation, the help asked of it and what it sees, and the keyboard shortcuts, and on the right
// the frequent questions, answered here, without network. Nothing is copied:
// the clipboard of this computer reaches no islet.
export function AboutPage({state, busy, run, navigate}: {state: State; busy: boolean; run: Run; navigate(panel: Panel): void}) {
  const {report, failed} = useReport();
  const facts = <>
    <ComputerFacts state={state} report={report}/>
    <SettingsGroup><Details report={report}/></SettingsGroup>
  </>;
  return <div className="grid gap-6">
    <StateBanner state={state} report={report} failed={failed} busy={busy} run={run}/>
    <div className="grid items-start gap-x-6 gap-y-8 lg:grid-cols-[minmax(0,1fr)_minmax(0,1.3fr)]">
      <div className="grid min-w-0 content-start gap-8">
        {state.organization?.support
          ? <SettingsSection icon={<Building2/>} title="Votre assistance" bare><SupportCard state={state}/>{facts}</SettingsSection>
          : <div className="grid min-w-0 content-start gap-3">{facts}</div>}
        <OrganizationLinkSection state={state} busy={busy} run={run}/>
        <OrganizationAssistanceSection state={state} busy={busy}/>
        <OrganizationVisibility state={state}/>
        <ShortcutsSection/>
      </div>
      <AboutQuestions state={state} navigate={navigate}/>
    </div>
  </div>;
}

// The compact « À propos », from the « i » of the Control centre: whether
// things go well, whom to call, what they ask; the frequent questions and
// the details in the page, by its arrows or the button at the end.
export function MiniAbout({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  const {report, failed} = useReport();
  return <MiniView title="À propos" page="about">
    <StateBanner state={state} report={report} failed={failed} busy={busy} run={run} compact/>
    {state.organization?.support && <section className="grid gap-2" aria-label="Votre assistance">
      <SettingsLabel>Votre assistance</SettingsLabel>
      <SupportCard state={state} compact/>
    </section>}
    <ComputerFacts state={state} report={report}/>
    <Button variant="ghost" className="justify-self-start" onClick={() => void api().Expand('about')}><CircleHelp/>Questions fréquentes et détails</Button>
  </MiniView>;
}
