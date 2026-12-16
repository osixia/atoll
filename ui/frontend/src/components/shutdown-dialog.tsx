import { useEffect, useState, type ComponentProps } from 'react';
import { RefreshCw, Lock, LogOut, Power, RotateCcw, type LucideIcon } from 'lucide-react';
import { api, type State } from '@/bridge';
import { Button } from '@/components/ui/button';
import { Dialog, DialogChoice, DialogChoiceMedia, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/dialog';
import { Item, ItemContent, ItemDescription, ItemTitle } from '@/components/ui/item';
import { SettingsGroup } from '@/components/settings-group';
import { MiniView } from '@/components/mini-view';

type Run = (action: () => Promise<void>) => Promise<void>;

// How the question is asked: complete from the power key or the Control
// centre, where no menu of the person is at hand; from the menu,
// without locking nor leaving the session, which its menu has; session,
// leaving the session asked from that menu, under way at once.
export type ShutdownMode = 'full' | 'menu' | 'session';

// The question of the power key pressed while the full window shows (App).
export function ShutdownDialog({open, onOpenChange, mode, state, busy, run}: {open: boolean; onOpenChange(open: boolean): void; mode: ShutdownMode; state: State | null; busy: boolean; run: Run}) {
  return <Dialog open={open} onOpenChange={onOpenChange}>
    <ShutdownContent open={open} mode={mode} state={state} busy={busy} run={run} onClose={() => onOpenChange(false)}/>
  </Dialog>;
}

// The question asked alone, complete: the same dialog, in a transparent
// window centred over the veils, without its overlay. Closing it, by its
// cross, Escape, Cancel or the end of the choice, hides the window.
export function ShutdownWindow({state, busy, run}: {state: State | null; busy: boolean; run: Run}) {
  const [open, setOpen] = useState(true);
  const close = () => { setOpen(false); void api().Close().catch(() => {}); };
  return <Dialog open={open} modal={false} onOpenChange={value => { if (!value) close(); }}>
    <ShutdownContent open={open} mode="full" state={state} busy={busy} run={run} onClose={close} onInteractOutside={event => event.preventDefault()}/>
  </Dialog>;
}

// The question asked from the Control centre, complete, in a compact view as
// its other tiles open: the same choices; Cancel, or the end of the choice,
// closes the view.
export function ShutdownView({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  return <MiniView label="Éteindre ou verrouiller" title="Éteindre ou verrouiller">
    <ShutdownChoices mode="full" state={state} busy={busy} run={run} onClose={() => void api().Close().catch(() => {})}/>
  </MiniView>;
}

// The content of the dialog. Closed, its choices are unmounted: a shutdown
// under way is cancelled.
function ShutdownContent({open, mode, state, busy, run, onClose, ...props}: ComponentProps<typeof DialogContent> & {
  open: boolean; mode: ShutdownMode; state: State | null; busy: boolean; run: Run; onClose(): void;
}) {
  const title = {full: 'Éteindre ou verrouiller', menu: 'Éteindre', session: 'Fermer la session'}[mode];
  return <DialogContent {...props}>
    <DialogHeader>
      <DialogTitle>{title}</DialogTitle>
      <DialogDescription className="sr-only">Choisissez ce que fait l’ordinateur.</DialogDescription>
    </DialogHeader>
    {open && <ShutdownChoices mode={mode} state={state} busy={busy} run={run} onClose={onClose}/>}
  </DialogContent>;
}

// The choices, in groups: turning off, then locking, then leaving the
// session; restarting, seldom needed, stays aside. The host never sleeps (ARCHITECTURE.md 2): a lock ends with a shutdown. Turning off
// closes the environments first, as their own close does, on the screen of
// the shutdown (ShutdownOverlay), which says which are closing; one that
// does not close holds it back until forced, the loss of its unsaved work
// said then. Cancelling there keeps the computer on, the environments
// already closed staying closed.
function ShutdownChoices({mode, state, busy, run, onClose}: {mode: ShutdownMode; state: State | null; busy: boolean; run: Run; onClose(): void}) {
  // The screen of the shutdown follows on the whole screen (ShutdownOverlay),
  // with the islets that do not close and their forcing, which the state
  // says (stuck), not an error.
  const prepared = state?.systemUpdate?.prepared;
  const until = state?.systemUpdate?.installUntil ?? 0;
  const [tick, refresh] = useState(0);
  useEffect(() => {
    if (!prepared || until <= Date.now()) return;
    const timer = setTimeout(() => refresh(n => n + 1), Math.min(2147483647, until - Date.now() + 1));
    return () => clearTimeout(timer);
  }, [prepared, until, tick]);
  const canWait = !prepared || until > Date.now();
  const leave = (how: 'off' | 'restart' | 'session', update = false) => void run(async () => {
    if (update && prepared) return api().ShutdownWithUpdate(how === 'restart', false, prepared);
    await (how === 'session' ? api().Logout(false) : api().Shutdown(how === 'restart', false));
  });
  // Leaving the session from the menu of the person starts at once.
  useEffect(() => { if (mode === 'session') leave('session'); }, []);
  const cancel = onClose;
  const lock = () => void run(async () => {
    await api().Lock();
    onClose();
  });
  return <>
    {mode !== 'session' && <div className="flex flex-col gap-3">
      {prepared && <SettingsGroup>
        <DialogChoice icon={<RefreshCw/>} title="Mettre à jour et éteindre" disabled={busy} autoFocus={!canWait} onClick={() => leave('off', true)}
          text={canWait ? 'La nouvelle version sera utilisée au prochain démarrage.' : 'Cette mise à jour ne peut plus être reportée.'}/>
        <DialogChoice icon={<RotateCcw/>} title="Mettre à jour et redémarrer" disabled={busy} onClick={() => leave('restart', true)}/>
      </SettingsGroup>}
      {canWait && <SettingsGroup>
        <DialogChoice icon={<Power/>} title="Éteindre" autoFocus disabled={busy} onClick={() => leave('off')}
          text={prepared ? 'Garder la version actuelle.' : undefined}/>
      </SettingsGroup>}
      {mode === 'full' && <SettingsGroup>
        <DialogChoice icon={<Lock/>} title="Verrouiller" disabled={busy} onClick={lock} text="Vous reprenez là où vous en étiez."/>
      </SettingsGroup>}
      {mode === 'full' && state?.canLogout && <SettingsGroup>
        <DialogChoice icon={<LogOut/>} title="Fermer la session" disabled={busy} onClick={() => leave('session')} text="Retour à l’écran de connexion."/>
      </SettingsGroup>}
    </div>}
    <DialogFooter className="justify-between sm:justify-between">
      <div className="flex flex-wrap gap-2">
        {mode !== 'session' && canWait && <Button variant="ghost" disabled={busy} onClick={() => leave('restart')}><RotateCcw/>Redémarrer</Button>}
      </div>
      <Button variant="ghost" onClick={cancel}>Annuler</Button>
    </DialogFooter>
  </>;
}

// One of the choices: what it is for, in a sentence.
function Choice({icon: Icon, title, text, autoFocus, disabled, onClick}: {icon: LucideIcon; title: string; text: string; autoFocus?: boolean; disabled: boolean; onClick: () => void}) {
  return <Item variant="outline" asChild>
    <button type="button" autoFocus={autoFocus} className="w-full text-left focus:border-primary focus:ring-[3px] focus:ring-primary/50 disabled:opacity-50" disabled={disabled} onClick={onClick}>
      <DialogChoiceMedia><Icon/></DialogChoiceMedia>
      <ItemContent>
        <ItemTitle>{title}</ItemTitle>
        <ItemDescription>{text}</ItemDescription>
      </ItemContent>
    </button>
  </Item>;
}

