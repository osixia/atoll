import { useState } from 'react';
import { ChevronRight, SlidersHorizontal, UserCog } from 'lucide-react';
import { api, type Panel, type State } from '@/bridge';
import { AdminUnlockDialog } from '@/components/admin';
import { PendingUpdates } from '@/components/pages/updates';
import { SettingsSection } from '@/components/settings-group';
import { Button } from '@/components/ui/button';
import { administrationShown } from '@/lib/admin';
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
// what one sets once, the advanced settings, and the administration, by
// discreet buttons beside their title. Each card carries large in its
// background, bottom right, a little cut by its edge, lightly violet, the
// icon of its page, which plays its cartoon (styles.css) when the card is
// hovered or focused.
export function SettingsPage({state, busy, run, navigate}: {state: State; busy: boolean; run: Run; navigate(panel: Panel): void}) {
  return <div className="grid gap-8">
    <SettingsSection title="Mises à jour" bare
      action={<Button variant="ghost" size="sm" onClick={() => navigate('updates')}>Voir le détail<ChevronRight/></Button>}>
      <PendingUpdates state={state} busy={busy} run={run}/>
    </SettingsSection>
    <SettingsSection title="Réglages" bare action={<div className="flex gap-1">
      <Button variant="ghost" size="sm" onClick={() => navigate('protection')}><SlidersHorizontal/>Paramètres avancés</Button>
      <AdministrationButton state={state} run={run} navigate={navigate}/>
    </div>}>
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

// The administration, reserved: open, its page; else the administrator mode
// opens at once without code, after the code with one, and its page then
// (its badge in the header and the bars says it is open, and the compact
// view of that badge leaves it). Through run, as every action: the state
// read again at once.
function AdministrationButton({state, run, navigate}: {state: State; run: Run; navigate(panel: Panel): void}) {
  const [asking, setAsking] = useState(false);
  const admin = state.admin;
  if (!admin?.available && !administrationShown(state)) return null;
  const open = () => {
    if (administrationShown(state)) navigate('organization');
    else if (admin.protected) setAsking(true);
    else void run(() => api().ShowAdmin(true)).then(() => navigate('organization'));
  };
  return <>
    <Button variant="ghost" size="sm" onClick={open}><UserCog/>Administration</Button>
    {admin?.available && admin.protected && <AdminUnlockDialog admin={admin} open={asking} onOpenChange={setAsking} onUnlocked={() => { setAsking(false); void run(async () => {}).then(() => navigate('organization')); }}
      description="Les réglages réservés à l’administrateur apparaissent dans chaque page. Le mode administrateur reste ouvert 15 minutes."/>}
  </>;
}
