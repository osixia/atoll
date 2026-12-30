import type { State } from '@/bridge';
import { HomeCardsChoice } from '@/components/home-cards-choice';
import { PersonalLockSection } from '@/components/lock-settings';
import { BackgroundSection, WavesSection } from '@/components/pages/appearance';
import { SpaceSection } from '@/components/pages/protection';

// « Mon espace »: what is the person's own, their code of unlocking and the
// lock on one side, how Osixia Atoll looks for them on the other. Theirs in
// the administrator mode too, whose rules stay in the advanced settings;
// only fixed when the policy imposes it.
export function SpacePage(props: {state: State; busy: boolean; run(action: () => Promise<void>): Promise<void>}) {
  return <div className="grid items-start gap-x-10 gap-y-8 lg:grid-cols-2">
    <div className="grid gap-8">
      <SpaceSection {...props}/>
      <PersonalLockSection {...props}/>
    </div>
    <div className="grid gap-8">
      <BackgroundSection {...props}/>
      <WavesSection {...props}/>
      <HomeCardsChoice {...props}/>
    </div>
  </div>;
}
