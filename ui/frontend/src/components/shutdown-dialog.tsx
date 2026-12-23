import { useEffect, useRef, useState, type ComponentProps } from 'react';
import { Lock, LogOut, Power, RotateCcw, type LucideIcon } from 'lucide-react';
import { api, onBlank, type State } from '@/bridge';
import { Countdown } from '@/components/countdown';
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

// Without an answer, the question of the power key turns the computer off
// at the end of this delay (ARCHITECTURE.md 11.1.2, « Bouton
// d’alimentation »).
export const unansweredOffSeconds = 60;

// The question of the power key pressed while the full window shows (App);
// countdown: unanswered, it turns the computer off.
export function ShutdownDialog({open, onOpenChange, mode, state, busy, run, countdown = false}: {open: boolean; onOpenChange(open: boolean): void; mode: ShutdownMode; state: State | null; busy: boolean; run: Run; countdown?: boolean}) {
  return <Dialog open={open} onOpenChange={onOpenChange}>
    <ShutdownContent open={open} mode={mode} state={state} busy={busy} run={run} countdown={countdown} onClose={() => onOpenChange(false)}/>
  </Dialog>;
}

// The question asked alone, complete: the same dialog, in a transparent
// window centred over the veils, without its overlay. Closing it, by its
// cross, Escape, Cancel or the end of the choice, hides the window.
export function ShutdownWindow({state, busy, run}: {state: State | null; busy: boolean; run: Run}) {
  const [open, setOpen] = useState(true);
  const close = () => { setOpen(false); void api().Close().catch(() => {}); };
  return <Dialog open={open} modal={false} onOpenChange={value => { if (!value) close(); }}>
    <ShutdownContent open={open} mode="full" state={state} busy={busy} run={run} countdown onClose={close} onInteractOutside={event => event.preventDefault()}/>
  </Dialog>;
}

// The question asked from the Control centre, complete, in a compact view as
// its other tiles open: the same choices, without countdown, the person
// having just asked; Cancel, or the end of the choice, closes the view.
export function ShutdownView({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  return <MiniView label="Éteindre ou verrouiller" title="Éteindre ou verrouiller">
    <ShutdownChoices mode="full" state={state} busy={busy} run={run} onClose={() => void api().Close().catch(() => {})}/>
  </MiniView>;
}

// The content of the dialog. Closed, its choices are unmounted: a shutdown
// under way is cancelled.
function ShutdownContent({open, mode, state, busy, run, countdown, onClose, ...props}: ComponentProps<typeof DialogContent> & {
  open: boolean; mode: ShutdownMode; state: State | null; busy: boolean; run: Run; countdown: boolean; onClose(): void;
}) {
  const title = {full: 'Éteindre ou verrouiller', menu: 'Éteindre', session: 'Fermer la session'}[mode];
  return <DialogContent {...props}>
    <DialogHeader>
      <DialogTitle>{title}</DialogTitle>
      <DialogDescription className="sr-only">Choisissez ce que fait l’ordinateur.</DialogDescription>
    </DialogHeader>
    {open && <ShutdownChoices mode={mode} state={state} busy={busy} run={run} countdown={countdown} onClose={onClose}/>}
  </DialogContent>;
}

// The choices, in groups: turning off, then locking, then leaving the
// session; restarting, seldom needed, stays aside. The host never sleeps (ARCHITECTURE.md 2): a lock ends with a shutdown. Turning off
// closes the environments first, as their own close does, on the screen of
// the shutdown (ShutdownOverlay), which says which are closing; one that
// does not close holds it back until forced, the loss of its unsaved work
// said then. Cancelling there keeps the computer on, the environments
// already closed staying closed.
//
// A system update ready takes effect at the next start however the
// computer goes off: nothing to choose, « Éteindre » only says it
// (ARCHITECTURE.md 13.3, « Prise d’effet »).
//
// Asked by the power key (countdown), the question unanswered has
// osixia-atoll-agent turn the computer off as when nobody is there, an islet
// that does not close cut, for a computer whose keyboard and mouse no longer
// work (ARCHITECTURE.md 11.1.2, « Bouton d’alimentation »). It counts only while
// it shows and waits: not hidden, locked, turning off, during the countdown
// of the battery (one deadline on the screen) nor while an action runs; any
// choice, or closing it, stops it.
function ShutdownChoices({mode, state, busy, run, countdown = false, onClose}: {mode: ShutdownMode; state: State | null; busy: boolean; run: Run; countdown?: boolean; onClose(): void}) {
  // The screen of the shutdown follows on the whole screen (ShutdownOverlay),
  // with the islets that do not close and their forcing, which the state
  // says (stuck), not an error.
  const prepared = state?.systemUpdate?.prepared;
  const leave = (how: 'off' | 'restart' | 'session') => void run(async () => {
    await (how === 'session' ? api().Logout(false) : api().Shutdown(how === 'restart', false));
  });
  // Leaving the session from the menu of the person starts at once.
  useEffect(() => { if (mode === 'session') leave('session'); }, []);
  const [answered, setAnswered] = useState(false);
  const battery = state?.batteryGuard;
  const waiting = countdown && mode === 'full' && !answered && !busy && !!state && !state.lock?.phase && !state.leaving && !battery?.offAt && !battery?.turningOff;
  const left = useUnansweredOff(waiting, () => { setAnswered(true); void run(() => api().TurnOffUnanswered()); });
  const choose = (how: 'off' | 'restart' | 'session') => { setAnswered(true); leave(how); };
  const cancel = onClose;
  const lock = () => { setAnswered(true); void run(async () => {
    await api().Lock();
    onClose();
  }); };
  return <>
    {mode !== 'session' && <div className="flex flex-col gap-3">
      <SettingsGroup>
        <DialogChoice icon={<Power/>} title="Éteindre" autoFocus disabled={busy} onClick={() => choose('off')}
          text={prepared ? 'La nouvelle version sera utilisée au prochain démarrage.' : undefined}/>
      </SettingsGroup>
      {mode === 'full' && <SettingsGroup>
        <DialogChoice icon={<Lock/>} title="Verrouiller" disabled={busy} onClick={lock} text="Vous reprenez là où vous en étiez."/>
      </SettingsGroup>}
      {mode === 'full' && state?.canLogout && <SettingsGroup>
        <DialogChoice icon={<LogOut/>} title="Fermer la session" disabled={busy} onClick={() => choose('session')} text="Retour à l’écran de connexion."/>
      </SettingsGroup>}
    </div>}
    {left !== null && <div><Countdown remaining={left} className="text-sm text-muted-foreground tabular-nums"
      lead="Sans réponse, l’ordinateur s’éteint dans"/></div>}
    <DialogFooter className="justify-between sm:justify-between">
      <div className="flex flex-wrap gap-2">
        {mode !== 'session' && <Button variant="ghost" disabled={busy} onClick={() => choose('restart')}><RotateCcw/>Redémarrer</Button>}
      </div>
      <Button variant="ghost" onClick={cancel}>Annuler</Button>
    </DialogFooter>
  </>;
}

// The seconds left before the question of the power key, unanswered, ends
// (end), null while it does not count (active false, or its window hidden):
// one wake-up a second, only while it counts, the full delay again each
// time it starts counting.
function useUnansweredOff(active: boolean, end: () => void): number | null {
  const [shown, setShown] = useState(() => !document.hidden);
  useEffect(() => {
    const visibility = () => setShown(!document.hidden);
    document.addEventListener('visibilitychange', visibility);
    // The window being hidden blanks its page first.
    const offBlank = onBlank(() => setShown(false));
    return () => { document.removeEventListener('visibilitychange', visibility); offBlank(); };
  }, []);
  const counting = active && shown;
  const [left, setLeft] = useState(unansweredOffSeconds);
  const ending = useRef(end);
  ending.current = end;
  useEffect(() => {
    setLeft(unansweredOffSeconds);
    if (!counting) return;
    const until = Date.now() + unansweredOffSeconds * 1000;
    const timer = setInterval(() => {
      const seconds = Math.max(0, Math.ceil((until - Date.now()) / 1000));
      setLeft(seconds);
      if (seconds === 0) {
        clearInterval(timer);
        ending.current();
      }
    }, 1000);
    return () => clearInterval(timer);
  }, [counting]);
  return counting ? left : null;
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

