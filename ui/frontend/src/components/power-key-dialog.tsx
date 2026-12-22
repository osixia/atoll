import { useEffect, useState } from 'react';
import { Power } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/dialog';
import { useCountdown } from '@/components/countdown';

// The power key outside the session (ARCHITECTURE.md 11.1.2, « Bouton
// d’alimentation »), in the start window and that of the installation:
// osixia-atoll-ui keeps the countdown and turns the computer off at its end
// (cmd/osixia-atoll-ui power_key.go); the page only shows the question and
// passes the answer on.
type Wails = {
  Call: {ByName(name: string, ...args: unknown[]): Promise<unknown>};
  Events: {On(name: string, callback: (event: {data: unknown}) => void): () => void};
};
export interface PowerKeyState { offAt: number; off: boolean }
const wails = (window as unknown as {wails?: Wails}).wails;
const call = (method: string) => wails!.Call.ByName(`main.VaultAPI.${method}`);

// The question as the window tells it. install: the window of the
// installation, which says the installation is to do again while it is not
// done.
export function PowerKeyDialog({install = false}: {install?: boolean}) {
  const [state, setState] = useState<PowerKeyState>({offAt: 0, off: false});
  const [done, setDone] = useState(false);
  useEffect(() => {
    if (!wails) return;
    void call('PowerKey').then(s => setState(s as PowerKeyState));
    return wails.Events.On('power-key', event => setState(event.data as PowerKeyState));
  }, []);
  useEffect(() => {
    if (!wails || !install) return;
    const phase = (v: unknown) => setDone((v as {phase?: string} | null)?.phase === 'done');
    void wails.Call.ByName('main.InstallAPI.State').then(phase);
    return wails.Events.On('install', event => phase(event.data));
  }, [install]);
  return <PowerKeyQuestion state={state} unfinished={install && !done}
    onCancel={() => void call('CancelPowerKey').catch(() => {})}
    onConfirm={() => void call('ConfirmPowerKey').catch(() => {})}/>;
}

// « Éteindre ? », its countdown, « Annuler » and « Éteindre ». unfinished:
// turning off loses the installation under way, which it says, its
// « Éteindre » red; otherwise nothing is lost, its « Éteindre » confirms,
// violet. Closing it cancels.
export function PowerKeyQuestion({state, unfinished, onCancel, onConfirm}: {state: PowerKeyState; unfinished: boolean; onCancel(): void; onConfirm(): void}) {
  const seconds = useCountdown(state.off ? 0 : state.offAt);
  const open = state.off || state.offAt > 0;
  const spoken = !state.off && seconds > 0 && (seconds % 10 === 0 || seconds <= 5) ? `L’ordinateur s’éteint dans ${seconds} secondes.` : '';
  const [said, setSaid] = useState('');
  useEffect(() => { if (spoken) setSaid(spoken); }, [spoken]);
  // The countdown describes the question, unless the installation lost
  // does, said first.
  const countdown = state.off ? 'L’ordinateur s’éteint.' : `L’ordinateur s’éteint dans ${seconds} s.`;
  const line = 'text-sm text-muted-foreground tabular-nums';
  return <Dialog open={open} onOpenChange={value => { if (!value && !state.off) onCancel(); }}>
    <DialogContent>
      <DialogHeader>
        <DialogTitle>Éteindre ?</DialogTitle>
        {unfinished && <DialogDescription>L’installation n’est pas finie : il faudra la refaire.</DialogDescription>}
      </DialogHeader>
      {unfinished ? <p className={line}>{countdown}</p> : <DialogDescription className={line}>{countdown}</DialogDescription>}
      <p role="status" className="sr-only">{state.off ? 'L’ordinateur s’éteint.' : said}</p>
      <DialogFooter>
        <Button variant="ghost" disabled={state.off} autoFocus={unfinished} onClick={onCancel}>Annuler</Button>
        <Button variant={unfinished ? 'destructive' : 'default'} disabled={state.off} autoFocus={!unfinished} onClick={onConfirm}><Power/>Éteindre</Button>
      </DialogFooter>
    </DialogContent>
  </Dialog>;
}
