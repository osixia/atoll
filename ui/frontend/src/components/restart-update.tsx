import { useState } from 'react';
import { RotateCcw } from 'lucide-react';
import { api, type State } from '@/bridge';
import { isOpen } from '@/lib/environments';
import { Button } from '@/components/ui/button';
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/dialog';
import { SettingsGroup, SettingsRow } from '@/components/settings-group';

type Run = (action: () => Promise<void>) => Promise<void>;

const dateTime = (ms: number) => new Date(ms).toLocaleString('fr-FR', {dateStyle: 'long', timeStyle: 'short'});

const restart = (run: Run) => void run(() => api().Shutdown(true, false));

// Restarts the computer; islets open, it first says to save the work.
export function RestartButton({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  const [asking, setAsking] = useState(false);
  return <>
    <Button disabled={busy} onClick={() => state.environments.some(isOpen) ? setAsking(true) : restart(run)}><RotateCcw/>Redémarrer</Button>
    <RestartDialog open={asking} onOpenChange={setAsking} state={state} busy={busy} run={run}/>
  </>;
}

// Goes back to the version before: the computer restarts, always asked.
export function ReturnButton({version, state, busy, run}: {version: string; state: State; busy: boolean; run: Run}) {
  const [asking, setAsking] = useState(false);
  return <>
    <Button variant="ghost" disabled={busy} onClick={() => setAsking(true)}>Revenir à cette version…</Button>
    <Dialog open={asking} onOpenChange={setAsking}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Revenir à la version {version} d’Osixia Atoll ?</DialogTitle>
          <DialogDescription>
            Cet ordinateur va redémarrer. {state.environments.some(isOpen) && 'Enregistrez d’abord votre travail : ce qui est ouvert sera fermé. '}
            Vos documents restent en place, mais des changements faits depuis la mise à jour peuvent être perdus, comme un îlot ajouté ou un réglage.
          </DialogDescription>
        </DialogHeader>
        <DialogFooter>
          <Button variant="ghost" onClick={() => setAsking(false)}>Annuler</Button>
          <Button disabled={busy} onClick={() => { setAsking(false); void run(() => api().ReturnSystem(version)); }}><RotateCcw/>Revenir et redémarrer</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  </>;
}

// The question before a restart: needed, asked by an islet that cannot open
// before it.
export function RestartDialog({open, onOpenChange, state, busy, run, needed = false}: {open: boolean; onOpenChange(open: boolean): void; state: State; busy?: boolean; run: Run; needed?: boolean}) {
  const working = state.environments.some(isOpen);
  return <Dialog open={open} onOpenChange={onOpenChange}>
    <DialogContent>
      <DialogHeader>
        <DialogTitle>{needed ? 'Redémarrez pour installer la mise à jour' : 'Redémarrer cet ordinateur ?'}</DialogTitle>
        <DialogDescription>
          {needed && 'Une mise à jour d’Osixia Atoll attend depuis trop longtemps. Vous pourrez ouvrir vos îlots après le redémarrage. '}
          {working && 'Enregistrez d’abord votre travail : ce qui est ouvert sera fermé.'}
        </DialogDescription>
      </DialogHeader>
      <DialogFooter>
        <Button variant="ghost" onClick={() => onOpenChange(false)}>Annuler</Button>
        <Button disabled={busy} onClick={() => { onOpenChange(false); restart(run); }}><RotateCcw/>Redémarrer</Button>
      </DialogFooter>
    </DialogContent>
  </Dialog>;
}

// What the version ready says: when it installs, or until when to restart.
export function readyText(system: NonNullable<State['systemUpdate']>): string {
  if (system.restartNeeded) return 'Redémarrez pour l’installer. D’ici là, un îlot fermé ne peut plus s’ouvrir ; ceux qui sont ouverts le restent.';
  if (system.restartUntil) return `Redémarrez avant le ${dateTime(system.restartUntil)} pour l’installer.`;
  return `Version ${system.prepared || system.version}, utilisée au prochain démarrage.`;
}

// On the home page, from the last day on.
export function RestartNotice({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  const system = state.systemUpdate;
  if (!system?.restartUntil || !system.restartSoon) return null;
  return <SettingsGroup>
    <SettingsRow role={system.restartNeeded ? 'alert' : 'status'} icon={<RotateCcw/>} title="Mise à jour d’Osixia Atoll prête" description={readyText(system)}>
      <RestartButton state={state} busy={busy} run={run}/>
    </SettingsRow>
  </SettingsGroup>;
}
