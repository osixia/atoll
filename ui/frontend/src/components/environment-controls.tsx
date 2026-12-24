import { useEffect, useState, type ReactNode } from 'react';
import { ArrowDownToLine, ChevronDown, ChevronsLeftRight, MonitorX, Power, TriangleAlert } from 'lucide-react';
import { api, type EnvironmentStatus, type ScreenMark, type State } from '@/bridge';
import { allScreens, canExtend, hereAction, hereSentences, isOpen, listNames, occupants, onThisScreen, openDescription, screenDescription, screenName, screenSentences } from '@/lib/environments';
import { accent } from '@/lib/colors';
import { cn } from '@/lib/utils';
import { ReleaseIcon } from '@/components/release';
import { Button } from '@/components/ui/button';
import { Popover, PopoverContent, PopoverTrigger } from '@/components/ui/popover';
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/dialog';
import { RestartDialog } from '@/components/restart-update';
import { Hint } from '@/components/hint';
import { Alert, AlertDescription } from '@/components/ui/alert';
import { Checkbox } from '@/components/ui/checkbox';
import { Label } from '@/components/ui/label';
import { automaticBackupDue } from '@/lib/backups';
import { menuSurface } from '@/lib/surface';

type Run = (action: () => Promise<void>, options?: {free?: boolean}) => Promise<void>;

// Opens an environment, started or resumed first: one verb whatever its
// state, everywhere: on the screen of the interface, alone there or also
// there when shown elsewhere, or on another screen of the host when given;
// without screens, on its own. The interface then closes over it. One it replaces stays
// open, as those of other groups paused or put in standby: nothing is asked,
// as when switching apps. A dialog asks only when unsaved work would be lost.
// elsewhere are the other screens it can open on instead, but those it is
// shown on already. opening holds while it opens, which can take a while,
// from the click to the end of the operation on the host. The action leaves
// the rest of the interface free (free); the callers pass busy while any
// environment is under an operation, the host running one at once.
export function useOpenEnvironment(e: EnvironmentStatus, state: State, run: Run) {
  // The screen of the confirmation, empty for the default one.
  const [target, setTarget] = useState<string | string[] | null>(null);
  const [starting, setStarting] = useState(false);
  const [restarting, setRestarting] = useState(false);
  const opening = starting || e.operation === 'opening';
  const sentences = (output: string | string[]) => output ? screenSentences(state, e.id, output) : hereSentences(state, e.id);
  const mine = e.shown ? state.environmentScreens[e.id] ?? [] : [];
  const elsewhere = state.screens.filter(s => s.output !== state.output && !mine.includes(s.output));
  const use = async (output: string | string[] = '') => {
    setTarget(null);
    setStarting(true);
    await run(() => Array.isArray(output) ? api().UseEnvironmentEverywhere(e.id) : output ? api().UseEnvironmentOn(e.id, output) : api().UseEnvironmentHere(e.id), {free: true});
    setStarting(false);
  };
  // osixia-atoll-agent refuses it (ARCHITECTURE.md 13.3, « Délai pour
  // redémarrer »): the restart is offered rather than its refusal shown.
  const refused = e.state === 'off' && !!state.systemUpdate?.restartNeeded;
  const open = (output = '') => refused ? setRestarting(true) : sentences(output).lost ? setTarget(output) : void use(output);
  const openEverywhere = () => {
    const outputs = allScreens(state, e);
    if (refused) setRestarting(true);
    else if (sentences(outputs).lost) setTarget(outputs);
    else void use(outputs);
  };
  const dialog = restarting ? <RestartDialog open onOpenChange={setRestarting} state={state} run={run} needed/> : <Dialog open={target !== null} onOpenChange={value => !value && setTarget(null)}>
    <DialogContent style={accent(e.color)}>
      <DialogHeader>
        <DialogTitle className="flex items-center gap-2"><TriangleAlert className="size-5"/>Ouvrir {e.name} ?</DialogTitle>
        <DialogDescription asChild><div className="grid gap-2">{target !== null && sentences(target).texts.map(t => <p key={t}>{t}</p>)}</div></DialogDescription>
      </DialogHeader>
      <DialogFooter>
        <Button variant="ghost" onClick={() => setTarget(null)}>Annuler</Button>
        <Button aria-label={Array.isArray(target) ? `Ouvrir ${e.name} sur les écrans choisis` : openDescription(e, state, target || state.output)} onClick={() => void use(target ?? '')}><ReleaseIcon release="none"/>Ouvrir</Button>
      </DialogFooter>
    </DialogContent>
  </Dialog>;
  return {open, openEverywhere, opening, dialog, elsewhere};
}

// Callers can keep their own confirmation, including the selector's inline alert.
export type Opener = {
  open(output?: string): void;
  opening: boolean;
  elsewhere: ScreenMark[];
  dialog?: ReactNode;
};

// The button of an opener, with, when there are other screens, an arrow that
// offers them by their place, what is there said in a word; the screens show
// their number meanwhile, as on the page Écran. While it opens, it waits:
// « Ouverture… » shows once, under the name of the environment.
export function OpenButton({opener: {open, opening, dialog, elsewhere}, environment: e, state, busy, label = hereAction(state, e), variant = 'default', otherScreens = true, className}: {
  opener: Opener; environment: EnvironmentStatus; state: State; busy: boolean; label?: string; variant?: 'default' | 'outline'; otherScreens?: boolean; className?: string;
}) {
  const [menu, setMenu] = useState(false);
  // Shown already, it extends to the other screen, or moves there.
  const verb = !e.shown ? 'Ouvrir sur' : canExtend(state, e) ? 'Étendre à' : 'Déplacer sur';
  const toggle = (value: boolean) => {
    setMenu(value);
    if (value) void api().IdentifyScreens().catch(() => {});
  };
  return <div className="flex">
    <Button size="sm" variant={variant} disabled={busy || opening} aria-label={openDescription(e, state)} className={cn(otherScreens && elsewhere.length > 0 && 'rounded-r-none', className)} onClick={() => open()}>
      {!e.shown || label === 'Ouvrir' ? <ReleaseIcon release="none"/> : canExtend(state, e) ? <ChevronsLeftRight/> : <ArrowDownToLine/>}{label}
    </Button>
    {otherScreens && elsewhere.length > 0 && <Popover open={menu} onOpenChange={toggle}>
      <PopoverTrigger asChild>
        <Button size="sm" variant={variant} disabled={busy} className={cn('rounded-l-none px-2', variant === 'default' ? 'border-l border-l-primary-foreground/30' : 'border-l-0')} aria-label={`${verb} un autre écran`}><ChevronDown/></Button>
      </PopoverTrigger>
      <PopoverContent align="end" className={cn(menuSurface, 'grid w-64 gap-1 p-1.5 [&_button]:rounded-lg')} style={accent(e.color)}>
        <p className="px-2 py-1.5 text-xs text-muted-foreground">{verb} un autre écran</p>
        {elsewhere.map(s => {
          const there = occupants(state, s.output, e.id);
          return <Button key={s.output} variant="ghost" className="h-auto justify-start gap-3 px-2 py-1.5 text-left" aria-label={openDescription(e, state, s.output)}
            onClick={() => { setMenu(false); open(s.output); }}>
            <span className="flex size-7 shrink-0 items-center justify-center rounded-md border font-semibold">{s.number}</span>
            <span className="grid">
              <span className="first-letter:uppercase">{screenName(state, s)}</span>
              <span className="text-xs font-normal text-muted-foreground">{there.length ? `À la place de ${listNames(there)}` : 'Libre'}</span>
            </span>
          </Button>;
        })}
      </PopoverContent>
    </Popover>}
    {dialog}
  </div>;
}

// Pause the whole environment, releasing all its screens with work kept: an
// icon, its words in its hint.
export function BackgroundEnvironmentButton({environment: e, busy, run, label = false, className}: {environment: EnvironmentStatus; busy: boolean; run: Run; label?: boolean; className?: string}) {
  if (!e.shown) return null;
  return <Hint label={label ? undefined : 'Mettre en pause : ses écrans sont libérés, votre travail est conservé.'}>
    <Button size={label ? 'sm' : 'icon-sm'} variant={label ? 'outline' : 'ghost'} className={className} disabled={busy}
      aria-label={`Mettre ${e.name} en pause et libérer ses écrans. Votre travail est conservé.`}
      onClick={() => void run(() => api().ControlEnvironment(e.id, 'pause'), {free: true})}>
      <ReleaseIcon release="standby"/>
      {label && 'Mettre en pause'}
    </Button>
  </Hint>;
}

// Leaving this screen keeps the others; leaving the last one puts the
// environment in the background, with the same icon as in Cohabitation.
export function leaveEnvironmentScreen(e: EnvironmentStatus, state: State, run: Run) {
  if (!state.output || !onThisScreen(state, e)) return;
  const remaining = (state.environmentScreens[e.id] ?? []).filter(output => output !== state.output);
  void run(() => remaining.length === 0 ? api().ControlEnvironment(e.id, 'pause') : api().SetEnvironmentScreens(e.id, remaining), {free: remaining.length === 0});
}

export function LeaveScreenButton({environment: e, state, busy, run, textOnly = false}: {environment: EnvironmentStatus; state: State; busy: boolean; run: Run; textOnly?: boolean}) {
  if (!state.output || !onThisScreen(state, e)) return null;
  const remaining = (state.environmentScreens[e.id] ?? []).filter(output => output !== state.output);
  const last = remaining.length === 0;
  const screen = screenDescription(state);
  const description = last
    ? `Mettre en pause et libérer ${screen}. Votre travail est conservé.`
    : `Retirer de ${screen}. Reste affiché sur les autres écrans.`;
  const pause = last && !textOnly;
  const leave = () => leaveEnvironmentScreen(e, state, run);
  if (textOnly) return <Button size="sm" variant="outline" disabled={busy} aria-label={description} onClick={leave}>Libérer cet écran</Button>;
  return <Button size="sm" variant={pause ? 'outline' : 'ghost'} disabled={busy} aria-label={description} onClick={leave}>
    {pause ? <ReleaseIcon release="standby"/> : <MonitorX/>}
    {pause ? 'Mettre en pause' : 'Libérer cet écran'}
  </Button>;
}

// The confirmation of a stop: the unsaved work is lost.
function StopDialog({environment: e, state, open, onOpenChange, busy, onStop}: {environment: EnvironmentStatus; state?: State; open: boolean; onOpenChange: (open: boolean) => void; busy: boolean; onStop: (save: boolean) => void}) {
  // Saving by itself as it closes, or else at the person's choice.
  const automatic = !!state && e.backupable && automaticBackupDue(state, e.id);
  const offered = !!state && e.backupable && !automatic;
  const [save, setSave] = useState(false);
  const [shown, setShown] = useState(false);
  if (open && !shown) { setShown(true); setSave(false); }
  if (!open && shown) setShown(false);
  return <Dialog open={open} onOpenChange={onOpenChange}>
    <DialogContent style={accent(e.color)}>
      <DialogHeader>
        <DialogTitle className="flex items-center gap-2"><TriangleAlert className="size-5"/>Fermer {e.name} ?</DialogTitle>
        <DialogDescription>Enregistrez d’abord votre travail dans {e.name} : ce qui n’est pas enregistré sera perdu.</DialogDescription>
      </DialogHeader>
      {automatic && <p className="text-sm text-muted-foreground">Une sauvegarde de {e.name} sera faite en fermant.</p>}
      {offered && <div className="flex items-center gap-3">
        <Checkbox id={`${e.id}-save-closing`} checked={save} onCheckedChange={checked => setSave(checked === true)}/>
        <Label htmlFor={`${e.id}-save-closing`} className="font-normal">Sauvegarder {e.name} en fermant</Label>
      </div>}
      <DialogFooter>
        <Button variant="ghost" onClick={() => onOpenChange(false)}>Annuler</Button>
        <Button disabled={busy} onClick={() => { onOpenChange(false); onStop(offered && save); }}>Fermer</Button>
      </DialogFooter>
    </DialogContent>
  </Dialog>;
}

// The confirmation of a forced close, after a close the environment did not
// follow: stopped at once, its unsaved work is lost.
function ForceDialog({environment: e, open, onOpenChange, onForce}: {environment: EnvironmentStatus; open: boolean; onOpenChange: (open: boolean) => void; onForce: () => void}) {
  return <Dialog open={open} onOpenChange={onOpenChange}>
    <DialogContent style={accent(e.color)}>
      <DialogHeader>
        <DialogTitle className="flex items-center gap-2"><TriangleAlert className="size-5"/>Forcer la fermeture de {e.name} ?</DialogTitle>
        <DialogDescription>{e.name} ne s’est pas fermé de lui-même. Le forcer l’arrête tout de suite : ce qui n’est pas enregistré sera perdu.</DialogDescription>
      </DialogHeader>
      <DialogFooter>
        <Button variant="ghost" onClick={() => onOpenChange(false)}>Annuler</Button>
        <Button variant="destructive" onClick={() => { onOpenChange(false); onForce(); }}>Forcer la fermeture</Button>
      </DialogFooter>
    </DialogContent>
  </Dialog>;
}

// Closes an open environment from an icon or a labelled button, after confirmation. It waits while
// the environment closes, until it is off, which its status says once,
// under its name. One that does not follow its close can be forced, after a
// question, while the close waits on.
export function CloseEnvironmentButton({environment: e, busy, run, label}: {environment: EnvironmentStatus; busy: boolean; run: Run; label?: string}) {
  const [stopping, setStopping] = useState(false);
  if (!isOpen(e)) return null;
  const closing = e.operation === 'closing';
  const force = e.stuck;
  const actionLabel = force ? `Forcer la fermeture de ${e.name}` : `Fermer ${e.name}`;
  const button = <Button size={label ? 'sm' : 'icon-sm'} variant={label ? force ? 'destructive' : 'default' : 'ghost'} className={cn(!label && force && 'text-destructive')} aria-label={actionLabel} disabled={!force && (busy || closing)} onClick={() => setStopping(true)}>
    <Power/>{label && (force ? 'Forcer la fermeture' : label)}
  </Button>;
  return <>
    <Hint label={label ? undefined : force ? 'Forcer la fermeture' : 'Fermer'}>{button}</Hint>
    <CloseEnvironmentDialog environment={e} open={stopping} onOpenChange={setStopping} busy={busy} run={run}/>
  </>;
}

// The question before closing, or forcing the close of one that does not
// follow it, for a close asked from elsewhere, such as a menu. Forcing is
// never held by what waits for the close (busy). Closed by itself meanwhile,
// nothing more is asked (ARCHITECTURE.md 11.1.2).
export function CloseEnvironmentDialog({environment: e, state, open, onOpenChange, busy, run}: {environment: EnvironmentStatus; state?: State; open: boolean; onOpenChange: (open: boolean) => void; busy: boolean; run: Run}) {
  const closed = open && !isOpen(e);
  useEffect(() => { if (closed) onOpenChange(false); }, [closed]);
  if (closed) return null;
  return e.stuck
    ? <ForceDialog environment={e} open={open} onOpenChange={onOpenChange}
        onForce={() => void run(() => api().ForceCloseEnvironment(e.id), {free: true})}/>
    // A backup closes it first, then saves it (SaveBackup).
    : <StopDialog environment={e} state={state} open={open} onOpenChange={onOpenChange} busy={busy}
        onStop={save => void run(() => save ? api().SaveBackup(e.id, '') : api().ControlEnvironment(e.id, 'stop'), {free: true})}/>;
}

// In a question that closes the islet first and covers its card meanwhile:
// it does not close, and may be forced there too.
export function StuckNotice({environment: e, run}: {environment?: EnvironmentStatus; run: Run}) {
  const [forcing, setForcing] = useState(false);
  if (!e?.stuck) return null;
  return <Alert>
    <TriangleAlert className="text-warning"/>
    <AlertDescription className="flex flex-wrap items-center justify-between gap-2">
      <span>{e.name} ne se ferme pas.</span>
      <Button size="sm" variant="outline" onClick={() => setForcing(true)}><Power/>Forcer la fermeture</Button>
    </AlertDescription>
    <CloseEnvironmentDialog environment={e} open={forcing} onOpenChange={setForcing} busy={false} run={run}/>
  </Alert>;
}
