import { ChevronRight, SlidersHorizontal } from 'lucide-react';
import type { Panel, State } from '@/bridge';
import { PendingUpdates } from '@/components/pages/updates';
import { SettingsSection } from '@/components/settings-group';
import { Button } from '@/components/ui/button';
import { pageIcons } from '@/components/page-icons';
import { IconCard } from '@/components/icon-card';
import { volumeIcon } from '@/lib/volume';
import { titles } from '@/navigation';

// What each page of the settings holds, in a few everyday words.
const contents: [Panel, string][] = [
  ['sound', 'Haut-parleurs, micro et volume'],
  ['network', 'Wi-Fi, câble, Internet et réseaux privés'],
  ['screen', 'Luminosité, extinction, mode nuit et disposition des écrans'],
  ['devices', 'Clés USB, Bluetooth et caméra'],
  ['input', 'Disposition du clavier et souris'],
  ['energy', 'Batterie et profil d’énergie'],
];

type Run = (action: () => Promise<void>, options?: {free?: boolean}) => Promise<void>;

// This computer: its updates first, what waits and their detail one click
// away; then every setting of the computer, as the Control centre opens it;
// what one sets once, the advanced settings, the administration among them
// while the administrator mode is open, by a discreet button beside their
// title. Each card carries large in its
// background, bottom right, a little cut by its edge, lightly violet, the
// icon of its page, which plays its cartoon (styles.css) when the card is
// hovered or focused.
export function SettingsPage({state, busy, run, navigate}: {state: State; busy: boolean; run: Run; navigate(panel: Panel): void}) {
  return <div className="grid gap-8">
    <SettingsSection title="Mises à jour" bare
      action={<Button variant="ghost" size="sm" onClick={() => navigate('updates')}>Voir le détail<ChevronRight/></Button>}>
      <PendingUpdates state={state} busy={busy} run={run}/>
    </SettingsSection>
    <SettingsSection title="Réglages" bare action={
      <Button variant="ghost" size="sm" onClick={() => navigate('protection')}><SlidersHorizontal/>Paramètres avancés</Button>}>
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
        {contents.map(([panel, description]) => {
          const Icon = panel === 'sound' ? volumeIcon(state.audio.volume, state.audio.muted) : pageIcons[panel];
          return <button key={panel} type="button" data-icon-motion={panel} onClick={() => navigate(panel)}
            className="group rounded-xl text-left outline-none focus-visible:ring-[3px] focus-visible:ring-ring/50">
            <IconCard gradient icon={Icon} title={titles[panel]} className="transition-colors group-hover:border-primary group-focus-visible:border-primary">{description}</IconCard>
          </button>;
        })}
      </div>
    </SettingsSection>
  </div>;
}
