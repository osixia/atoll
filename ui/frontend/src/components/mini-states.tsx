import { useEffect, useState } from 'react';
import { UserCog } from 'lucide-react';
import { api, type State } from '@/bridge';
import { MiniView } from '@/components/mini-view';
import { NotIsolatedItems } from '@/components/pages/protection';
import { PendingUpdates } from '@/components/pages/updates';
import { SettingsGroup, SettingsRow } from '@/components/settings-group';
import { Button } from '@/components/ui/button';
import { Progress } from '@/components/ui/progress';
import { adminMinutes, administrationShown, closeAdministration } from '@/lib/admin';

type Run = (action: () => Promise<void>) => Promise<void>;
type Props = {state: State; busy: boolean; run: Run};

// The views of the states of the bar, its icons (ARCHITECTURE.md 10.7):
// each says its state with the pieces of its page, which its arrows open;
// only Osixia Atoll opens the full window from the bar.

// What is not isolated from this computer, as the page Protection says it;
// its arrows lead to the administration whoever can change it, as the
// header of the full window.
export function MiniProtection({state, busy, run}: Props) {
  return <MiniView title="Protection réduite" page={administrationShown(state) ? 'computer' : 'protection'}>
    <p className="px-1 text-sm text-muted-foreground">Gérés par cet ordinateur lui-même, avec la protection de base.</p>
    <div className="grid gap-2"><NotIsolatedItems state={state} busy={busy} run={run}/></div>
  </MiniView>;
}

// The administrator mode open (ARCHITECTURE.md 12.10): its minutes left
// under a code, counted once a minute, and closing it, as the menu of the
// full window; its arrows open the page Réglages, whose rules it shows.
export function MiniAdmin({state, busy, run}: Props) {
  const admin = state.admin;
  const until = admin.protected ? admin.until : 0;
  const [now, setNow] = useState(Date.now());
  useEffect(() => {
    if (!until || until <= now) return;
    const timer = setTimeout(() => setNow(Date.now()), Math.min(60_000, until - now));
    return () => clearTimeout(timer);
  }, [until, now]);
  return <MiniView title="Mode administrateur" page="settings">
    <SettingsGroup>
      <SettingsRow icon={<UserCog/>} title={until > now ? `Ouvert · encore ${adminMinutes(until, now)} min` : 'Ouvert'}
        description="Les réglages réservés à l’administrateur apparaissent dans chaque page.">
        <Button variant="outline" disabled={busy} onClick={() => void run(() => closeAdministration(admin)).then(() => api().Close()).catch(() => {})}>Fermer l’administration</Button>
      </SettingsRow>
    </SettingsGroup>
  </MiniView>;
}

// What waits to update, as the page Mises à jour says it, with its
// download now or later; its arrows open that page.
export function MiniUpdates({state, busy, run}: Props) {
  return <MiniView title="Mises à jour" page="updates">
    <PendingUpdates state={state} busy={busy} run={run}/>
  </MiniView>;
}

// The protection of the disk after the installation (ARCHITECTURE.md
// 6.0.1): how far, nothing to do; ended while open, it says so.
export function MiniDiskKey({state}: {state: State}) {
  const percent = state.diskKey;
  return <MiniView title="Protection du disque">
    {percent === undefined
      ? <p className="px-1 text-sm text-muted-foreground">Le disque de cet ordinateur est protégé.</p>
      : <div className="grid gap-2 px-1">
        <p className="text-sm text-muted-foreground">Cet ordinateur termine la protection de son disque. Vous pouvez l’utiliser pendant ce temps.</p>
        <Progress value={percent} aria-label="Protection du disque"/>
        <p className="text-sm text-muted-foreground tabular-nums">{percent} %</p>
      </div>}
  </MiniView>;
}
