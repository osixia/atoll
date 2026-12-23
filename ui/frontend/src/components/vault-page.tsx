import { createContext, useCallback, useContext, useEffect, useId, useLayoutEffect, useMemo, useRef, useState, type FormEvent, type ReactElement, type ReactNode } from 'react';
import { PersonStanding, BatteryWarning, Clock, Fence, FolderLock, Hourglass, KeyRound, Keyboard, LifeBuoy, LockKeyhole, Mail, NotebookPen, Pause, Phone, Power, RectangleEllipsis, RotateCcw, Sailboat, TreePalm, TriangleAlert, User, UserCog, Ticket, Lightbulb, type LucideIcon } from 'lucide-react';
import { Alert, AlertDescription } from '@/components/ui/alert';
import { BatteryCountdown } from '@/components/battery-countdown';
import { StartOffLine } from '@/components/start-off';
import { BackgroundPicture } from '@/components/background-picture';
import { Brand } from '@/components/brand';
import { Dialog, DialogClose, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle, DialogTrigger } from '@/components/dialog';
import { OsixiaAtollLogo } from '@/components/osixia-atoll-logo';
import { CodeKindCards, CodeKindChoice, KeyPlug, fadeIn, keyUnavailable, keyMinCode, useChangeFade, keyReady, keyWaitWords, useKeyCheck, type KeyCheck } from '@/components/code-kind-choice';
import { Hint } from '@/components/hint';
import { AccessibilityPopover } from '@/components/accessibility-card';
import { IconCard } from '@/components/icon-card';
import { PasswordInput } from '@/components/password-input';
import { PageLights, PageWaves } from '@/components/waves';
import { PreviewPicker, previewCall, previewScreen } from '@/components/preview';
import { KeyboardWaitingCorner, type WaitingKeyboard } from '@/components/keyboard-waiting';
import { EnrollmentScreen, type Enrollment } from '@/components/enrollment-screen';
import { Button } from '@/components/ui/button';
import { Checkbox } from '@/components/ui/checkbox';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Progress } from '@/components/ui/progress';
import { Separator } from '@/components/ui/separator';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Spinner } from '@/components/ui/spinner';
import { type BatteryGuard, type ScreenPlace, type State, type USBFile } from '@/bridge';
import { SettingsChoice, SettingsChoices } from '@/components/settings-group';
import { isReaderKeys, startScreenReader } from '@/lib/screen-reader';
import { cn } from '@/lib/utils';
import { playPageMotion } from '@/lib/page-motion';
import { personColors, personGradient, personPair } from '@/lib/colors';
import { headerLeave, headerRound } from '@/components/header-buttons';

// What osixia-atoll-ui says of the start (cmd/osixia-atoll-ui VaultView).
// The organisation that manages this computer, from its policy, and its
// help desk, each part only when the policy gives it.
// A warning on the screens of the start, in amber over their background,
// not on the card of a page.
export const startWarning = 'border-amber-500/40 bg-amber-500/10 [&>svg]:text-amber-600 dark:[&>svg]:text-amber-400';

export interface Organization { name: string; logo: string; support: string; hours: string; phone: string; email: string }

// The organisation of the interface, as the screens of the start show it.
export const startOrganization = (state: State): Organization | null => {
  const o = state.organization;
  return o?.name ? {name: o.name, logo: o.logo ?? '', support: o.support?.name ?? '', hours: o.support?.hours ?? '', phone: o.support?.phone ?? '', email: o.support?.email ?? ''} : null;
};
export interface VaultView {
  // The screen of this window and where each screen is among the others:
  // its lights span them all, with those of its veils (PageLights).
  output?: string;
  places?: Record<string, ScreenPlace> | null;
  // locked: the computer locked, the code of unlocking to type again
  // (ARCHITECTURE.md 11.1.3).
  // enroll: the enrollment of a new computer by a key, in place of its
  // first start (enrollment-screen.tsx).
  mode: 'welcome' | 'open' | 'create' | 'restore' | 'recovered' | 'importNotice' | 'missing' | 'unavailable' | 'who' | 'locked' | 'opening' | 'enroll';
  first: boolean; welcome: boolean; admission: boolean; admitted: boolean; secret: boolean;
  // The policy makes or gives the person islets: the welcome says they are
  // on the home.
  islets?: boolean;
  organization: Organization | null;
  // A new computer on our ISO: the welcome offers « Utiliser un fichier d’organisation ».
  organizationFile?: boolean;
  // While the settings beside the organisation file taken are copied, how
  // far, from 0 to 100.
  organizationExport?: number;
  // The enrollment by a key under way, as osixia-atoll-agent says it.
  enrollment?: Enrollment;
  retryAfter: number; error: string;
  keyboard: string; layouts: {id: string; name: string}[] | null;
  // The accessibility of the window, the computer's (ARCHITECTURE.md 10.8).
  accessibility: StartAccessibility;
  existing?: boolean; importPending?: boolean; canCancelImport?: boolean; moving: boolean;
  done: number; total: number;
  // The keyboards that wait for an answer, their question shown over the
  // screen (KeyboardWaitingCorner, ARCHITECTURE.md 11.6.1).
  keyboards?: WaitingKeyboard[] | null;
  // The version of the picture of the organisation, 0 for none.
  background: number;
  // The recovery code to note, drawn by osixia-atoll-agent: of the vault to create,
  // or the new one after a recovery.
  recoveryCode: string;
  // The computer has a code of the administrator, who keeps the recovery
  // codes of its people.
  forAdministrator: boolean;
  administratorRecovers?: boolean;
  // The fewest characters of a new code, 0 for none, as osixia-atoll-agent says.
  minSecret?: number;
  // A security key may protect the space here; key: the space of the
  // person opens by theirs, whose code is asked, then a touch.
  keyOffered?: boolean;
  key?: boolean;
  // The fewest characters of the code given to a security key that has
  // none; keyRequired: the policy leaves the key alone to choose, no space
  // made where it is not offered (ARCHITECTURE.md 6.0.1).
  minKeyCode?: number;
  keyRequired?: boolean;
  keyRequiredBy?: string;
  // The TPM waits after too many wrong codes, which the administrator
  // code ends.
  tpmWaiting?: boolean;
  // After the right administrator code, their security key waited for
  // (ARCHITECTURE.md 12.10): what reads it restarts, it can be read, it
  // cannot for now; person: hers to plug in in its place. Empty: none.
  adminKey?: '' | 'starting' | 'ready' | 'failed' | 'person';
  // On our ISO, the lock of the computer by its TPM still provisional:
  // Secure Boot not active under the product's keys, or the first start
  // failed (firstStartFailed), ARCHITECTURE.md 6.0.1. Said before the
  // code, at each start until it is bound.
  provisionalLock?: boolean;
  firstStartFailed?: boolean;
  // The name of the person, instead of « Bonjour », locked instead of
  // « Ordinateur verrouillé » (ARCHITECTURE.md 11.1.3): in a session added
  // to a Linux, that of its account; on our ISO, the one given to the
  // person, empty without one.
  personName?: string;
  // Locked: when it saves everything and turns off without the person
  // (Unix milliseconds).
  lockDeadline?: number;
  // Locked, the space of the person still not set aside after the first
  // seconds: a work ends before the vault is protected (lock-screen.tsx).
  lockWaiting?: boolean;
  // The battery almost empty: the emergency shutdown, shown locked instead
  // of the time left, before the space opens in place of the screen
  // (ARCHITECTURE.md 10.3).
  battery?: BatteryGuard;
  // The start screen left alone: when it turns the computer off, during
  // its last minute only (start-off.tsx).
  startOffAt?: number;
  // The people to choose from on « Qui êtes-vous ? ».
  persons?: {id: string; name: string}[] | null;
  // The one chosen there for this start, empty with one person only.
  person?: string;
}
export type SetView = (v: VaultView) => void;
// imposed: by the configuration of the computer, greyed here and refused by
// osixia-atoll-agent; sound: the window plays the signature.
interface StartAccessibility { screenReader: boolean; voiceSpeed: number; highContrast: boolean; sound: boolean; by: Partial<Record<'screenReader' | 'voiceSpeed' | 'highContrast', string>>; imposed: {screenReader: boolean; voiceSpeed: boolean; highContrast: boolean} }

type Wails = {
  Call: {ByName(name: string, ...args: unknown[]): Promise<unknown>};
  Events: {On(name: string, callback: (event: {data: unknown}) => void): () => void};
};
const wails = (window as unknown as {wails?: Wails}).wails;
export const startCall = <T,>(method: string, ...args: unknown[]) =>
  (wails ? wails.Call.ByName(`main.VaultAPI.${method}`, ...args) : previewCall(method, ...args)) as Promise<T>;
const call = startCall;
export type StartCall = typeof call;
// The calls of the screens the locked screen shares with the start (Secret,
// RecoveryCode, and what they hold): those of the start window, or those
// the interface gives them while locked (LockedStart).
const Calls = createContext<StartCall>(call);
const useCall = () => useContext(Calls);

// The waves of the window, violet, as on the pages without islet.
const waves = {color: 'var(--primary)', seed: 'Osixia Atoll'};

// The screen of the start, before anything of the person shows, in the
// window of Osixia Atoll as the interface draws it. At the first start, its
// menu shows the steps: the welcome, their code to be let in, their secret
// (offered, or imposed by the policy); their islets, they add them in the
// interface afterwards (ARCHITECTURE.md 2.1). At the next ones, their
// secret alone, without menu: nothing is open yet
// to go to (ARCHITECTURE.md 6.0.1). osixia-atoll-agent checks the secret and counts
// the wrong ones; this page only passes it on, and keeps it no longer than
// the field.
export function VaultPage() {
  // In the preview, a screen of the interface drawn alone (previewScreen).
  const alone = wails ? null : previewScreen();
  return <>{alone ?? <StartScreens/>}{!wails && <PreviewPicker/>}</>;
}

// The first loading of the start and of the installation: the mark of
// Osixia Atoll fading in and out (styles.css), appearing
// after half a second, so a quick load shows nothing.
export function StartLoading() {
  return <Bare><main className="relative flex flex-1 items-center justify-center">
    <span role="status" aria-label="Chargement…" className="text-primary motion-safe:animate-in motion-safe:fade-in motion-safe:delay-500 fill-mode-both">
      <OsixiaAtollLogo aria-hidden className="osixia-atoll-logo-loop size-28"/>
    </span>
  </main></Bare>;
}

// The screen of the moment, as osixia-atoll-ui gives it, or the preview without it.
// The screen shown changes: its content moves as the pages of the full
// window (page-motion.ts), forward or back between steps in order, rising
// slightly between the others. appear: the first screen shown rises too,
// as the screen of the code after its first answer, for the frames of the
// first start, the installation, the locked screen and the shutdown; not a
// part inside one of them, which moves with its frame. The returned ref
// goes on the element that moves.
export function useScreenMotion(screen: string, order: readonly string[] = [], appear = false) {
  const element = useRef<HTMLElement | null>(null);
  const shown = useRef(screen);
  useLayoutEffect(() => { if (appear) playPageMotion(element.current, 'beside'); }, []); // eslint-disable-line react-hooks/exhaustive-deps
  useLayoutEffect(() => {
    const from = order.indexOf(shown.current), to = order.indexOf(screen);
    if (shown.current === screen) return;
    shown.current = screen;
    playPageMotion(element.current, from < 0 || to < 0 ? 'beside' : to > from ? 'forward' : 'back');
  }, [screen]); // eslint-disable-line react-hooks/exhaustive-deps
  return useCallback((node: HTMLElement | null) => { element.current = node; }, []);
}

// The screen of the window of the start and the places of the screens, for
// its lights, whichever frame draws them.
const StartPlaces = createContext<{output?: string; places?: Record<string, ScreenPlace> | null}>({});

// The screens before the space opens.
const beforeOpening = ['welcome', 'enroll', 'who', 'open', 'create', 'missing', 'unavailable'];

function StartScreens() {
  const [view, setView] = useState<VaultView | null>(null);
  const output = view?.output, places = view?.places;
  const where = useMemo(() => ({output, places}), [output, places]);
  // A keyboard that waits, over whatever screen: accepted here, it serves
  // only to open (ARCHITECTURE.md 11.6.1).
  return <StartPlaces.Provider value={where}>
    <StartScreen view={view} setView={setView}/>
    <KeyboardWaitingCorner keyboards={view?.keyboards} unlock answer={(id, accept) => call(accept ? 'AcceptKeyboard' : 'RefuseKeyboard', id)}/>
  </StartPlaces.Provider>;
}

function StartScreen({view, setView}: {view: VaultView | null; setView: SetView}) {
  useEffect(() => {
    void call<VaultView>('State').then(setView);
    return wails?.Events.On('vault', event => setView(event.data as VaultView));
  }, []);
  useStartAccessibility(view, setView);
  // Before the space opens, an emergency shutdown takes the place of the
  // screen: nothing to open, the computer turning off within the minute
  // (ARCHITECTURE.md 10.3); plugged in, the screen comes back.
  const emergency = !!view && beforeOpening.includes(view.mode) && !!(view.battery?.offAt || view.battery?.turningOff);
  const screen = useScreenMotion(emergency ? 'battery' : view?.mode ?? '');
  // Done on our ISO: the session of the person opens, and takes its place.
  if (!view || view.mode === 'opening') return <StartLoading/>;
  if (view.mode === 'welcome' && !emergency) return <FirstStart view={view} setView={setView}/>;
  if (view.mode === 'enroll' && view.enrollment && !emergency) return <EnrollmentScreen view={view} setView={setView} call={call} otherFile={view.organizationFile && <OrganizationFile disabled={false}/>}/>;
  return <Bare view={view} organization={view.organization} background={view.background} shutdown={!view.moving} setView={setView}>
    <main className="relative flex min-h-0 flex-1 flex-col items-center overflow-auto px-10 pb-16">
      <div className="my-auto flex w-full flex-col items-center"><StartPanel ref={screen} className="max-w-4xl">
        {view.mode === 'who' && !emergency ? <Who view={view} setView={setView}/>
          : emergency ? <PersonHeading view={view} title="Batterie trop faible" icon={BatteryWarning} line="Branchez l’ordinateur pour continuer."/>
          : view.mode === 'missing' ? <Missing organization={view.organization}/>
          : view.mode === 'unavailable' ? <Unavailable setView={setView}/>
          : view.mode === 'restore' ? <Restore view={view} setView={setView}/>
          : view.mode === 'importNotice' ? <div className="flex flex-col">
            <RestoreHeading view={view} title="Vos données ont été reprises">Les réglages de certains îlots n’ont pas pu être repris.</RestoreHeading>
            <Actions><Button size="lg" className="px-8" onClick={() => void call<VaultView>('Continue').then(setView)}>Continuer</Button></Actions>
          </div>
          : view.mode === 'recovered' ? <Recovered view={view} setView={setView}/>
          : <Secret view={view} setView={setView}/>}
      </StartPanel>{emergency ? <BatteryCountdown guard={view.battery} brief/> : <LockDeadlineBelow view={view}/>}<StartOffLine offAt={view.startOffAt} battery={view.battery}/></div>
    </main>
  </Bare>;
}

// The locked screen of the interface (lock-screen.tsx), drawn as the start
// (ARCHITECTURE.md 11.1.3): the same name, code and « Code oublié ? », then
// the new recovery code; the calls given by the interface, which passes
// them to osixia-atoll-agent. children, while paused or turning off, in place of
// the code.
// framed: its veil, the whole screen, as in the preview; in the interface,
// inside its window, with its lights and waves.
export function LockedStart({view, setView, calls, framed = false, children}: {view: VaultView; setView: SetView; calls: StartCall; framed?: boolean; children?: ReactNode}) {
  const screen = useScreenMotion(children ? 'aside' : view.mode === 'recovered' ? 'recovered' : 'secret', [], true);
  return <Calls.Provider value={calls}>
    <Bare view={view} organization={view.organization} shutdown={!children} setView={setView} framed={framed}>
      <main className="relative flex min-h-0 flex-1 flex-col items-center overflow-auto px-10 pb-16">
        <div className="my-auto flex w-full flex-col items-center">
          <StartPanel ref={screen} className="max-w-4xl">
            {children ?? (view.mode === 'recovered' ? <Recovered view={view} setView={setView}/>
              : <Secret view={view} setView={setView}/>)}
          </StartPanel>
          {!children && <LockDeadlineBelow view={view}/>}
        </div>
      </main>
    </Bare>
  </Calls.Provider>;
}

// The locked screen while the computer is paused, its lid closed (seen on
// a screen still plugged in): as the other screens of the start, the disc
// of the person when the computer has several.
export function PausedNotice({person}: {person?: string}) {
  return <StartTitle disc={<StartDisc person={person}><Pause className="size-10"/></StartDisc>} title="Ordinateur en pause">
    <p>Rien n’est perdu : rouvrez le capot pour reprendre.</p>
  </StartTitle>;
}

// The new recovery code after a recovery, to note before going on.
function Recovered({view, setView}: {view: VaultView; setView: SetView}) {
  const call = useCall();
  return <RecoveryCode view={view} setView={setView} title={view.forAdministrator ? 'Le nouveau code de secours, pour l’administrateur' : 'Votre nouveau code de secours'}
    text={view.forAdministrator
      ? 'L’ancien ne sert plus. Celui-ci ne s’affichera qu’une fois : l’administrateur le note maintenant et le garde.'
      : 'L’ancien ne sert plus. Celui-ci ne s’affichera qu’une fois : notez-le maintenant.'} next={() => void call<VaultView>('Continue').then(setView)} disc/>;
}

// The accessibility of the window, before a person is chosen: the high
// contrast, the screen reader, which says what has the focus
// (lib/screen-reader.ts), and Alt and S, which turn it on or off, as in the
// interface. Locked, the person's own apply, never these.
function useStartAccessibility(view: VaultView | null, setView: SetView) {
  const mine = view && view.mode !== 'locked' ? view.accessibility : undefined;
  const contrast = !!mine?.highContrast, reader = !!mine?.screenReader;
  // Imposed, Alt and S change nothing: osixia-atoll-agent would refuse.
  const known = !!mine && !mine.imposed.screenReader;
  useEffect(() => {
    if (contrast) document.documentElement.dataset.contrast = 'high';
    else delete document.documentElement.dataset.contrast;
  }, [contrast]);
  useEffect(() => {
    if (!reader) return;
    return startScreenReader((text, interrupt) => void call<void>('Speak', text, interrupt).catch(() => {}));
  }, [reader]);
  useEffect(() => {
    if (!known) return;
    const onKey = (event: KeyboardEvent) => {
      if (!isReaderKeys(event)) return;
      event.preventDefault();
      void call<VaultView>('SetScreenReader', !reader).then(setView);
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [known, reader, setView]);
}

// « Accessibilité », beside « Éteindre »: the screen reader, its speed and
// the high contrast of the window, kept for the computer.
function AccessibilityChoice({view, setView, hint, children}: {view: VaultView; setView: SetView; hint?: string; children: ReactElement}) {
  const {screenReader, voiceSpeed, highContrast, imposed} = view.accessibility;
  return <AccessibilityPopover hint={hint} imposed={imposed} by={view.accessibility.by} values={{screenReader, voiceSpeed, highContrast}} change={{
    highContrast: on => void call<VaultView>('SetHighContrast', on).then(setView),
    screenReader: on => void call<VaultView>('SetScreenReader', on).then(setView),
    voiceSpeed: value => void call<VaultView>('SetVoiceSpeed', value).then(setView),
  }}>{children}</AccessibilityPopover>;
}

// The colours of the screens of the start: those of the person once
// known, else the violet of Atoll. Two lights from the corners
// (PageLights), and the waves in their blend: one colour, the waves drifting, a gradient across them
// would drift with them.
function Ambient({person, background = 0}: {person?: string; background?: number}) {
  const [from, to] = personPair(person);
  const {output, places} = useContext(StartPlaces);
  // Over a picture of the organisation, no lights: it shows as it is.
  return <>
    {background > 0 ? <BackgroundPicture version={background} shade=""/> : <PageLights colors={[from, to]} output={output} places={places}/>}
    <PageWaves {...waves} tint={`color-mix(in oklab, ${from}, ${to})`} strength={1.7}/>
  </>;
}

// Nothing open behind (the start, its first, the installation): no window,
// the whole screen, black, its lights and its waves. The picture behind is
// the organisation's, when its policy gives one: that of the person stays
// in their space, closed until their secret.
export function Veil({background = 0, person, children}: {background?: number; person?: string; children: ReactNode}) {
  return <div className="relative flex h-dvh flex-col overflow-hidden bg-black text-foreground">
    <Ambient person={person} background={background}/>
    {children}
  </div>;
}

// Cards in the pane, and in the pages of the full interface: a line around
// them, no background of their own.
export const outlinedCards = '[&_[data-slot=card]]:border-foreground/18 [&_[data-slot=card]]:bg-transparent [&_[data-slot=card]]:shadow-none';

// The pane of a screen of the start, its disc astride its top edge
// (StartDisc): translucent over the lights and the waves, not blurred, the
// waves drifting behind it would have it blurred again at each of their
// steps.
export function StartPanel({ref, className, children}: {ref?: (node: HTMLElement | null) => void; className?: string; children: ReactNode}) {
  return <div ref={ref} className={cn('relative mt-12 flex w-full flex-col rounded-[28px] border border-foreground/12 bg-foreground/[0.06] px-10 pt-10 pb-8 shadow-2xl shadow-black/50', outlinedCards, className)}>{children}</div>;
}

// The disc of a screen of the start, astride the top of its pane: in the
// colour of the person, or the gradient of the Osixia logo.
export function StartDisc({person, children}: {person?: string; children: ReactNode}) {
  return <span aria-hidden className={cn('-mt-[88px] mb-5 flex size-24 shrink-0 items-center justify-center rounded-full text-white shadow-lg ring-[6px] ring-black/60', !person && 'osixia-gradient')} style={person ? {backgroundImage: personGradient(person)} : undefined}>{children}</span>;
}

// The title of a screen of the start, centred: its disc above, then the
// title and its few words.
export function StartTitle({disc, title, alert, children}: {disc?: ReactNode; title: ReactNode; alert?: boolean; children?: ReactNode}) {
  return <div className="flex flex-col items-center text-center">
    {disc}
    <h1 className="text-3xl font-bold tracking-tight text-balance">{title}</h1>
    {children && <div role={alert ? 'alert' : undefined} className="mt-2 max-w-2xl text-lg text-pretty text-muted-foreground">{children}</div>}
  </div>;
}

// « Éteindre » asks first, in a word, restarting aside. Nothing of the
// person is open yet; at the first start, what was chosen is to choose
// again, which the question says. Locked, the islets of the person are
// open and paused: osixia-atoll-agent closes them and turns off, without
// restarting, and what is not saved in them may be lost, which the
// question says (ARCHITECTURE.md 11.1.3).
function ShutdownDialog({setView, first, locked, disabled, children}: {setView: SetView; first?: boolean; locked?: boolean; disabled?: boolean; children: ReactNode}) {
  const call = useCall();
  const [busy, setBusy] = useState(false);
  const leave = (restart: boolean) => {
    setBusy(true);
    void call<VaultView>('Shutdown', restart).then(next => { setView(next); setBusy(false); });
  };
  return <Dialog>
    <DialogTrigger asChild disabled={disabled}>{children}</DialogTrigger>
    <DialogContent>
      <DialogHeader>
        <DialogTitle>Éteindre l’ordinateur ?</DialogTitle>
        {/* Nothing to say otherwise: the description stays for the screen reader alone. */}
        {locked || first
          ? <DialogDescription>{locked ? 'Ce qui n’est pas enregistré sera perdu.' : 'Au prochain démarrage, vous reprendrez ces étapes au début.'}</DialogDescription>
          : <DialogDescription className="sr-only">Éteindre ou redémarrer l’ordinateur.</DialogDescription>}
      </DialogHeader>
      {busy && <p role="status" className="flex items-center gap-2 text-sm text-muted-foreground"><Spinner/>Un instant…</p>}
      <DialogFooter className={locked ? undefined : 'sm:justify-between'}>
        {!locked && <Button variant="ghost" disabled={busy} onClick={() => leave(true)}><RotateCcw/>Redémarrer</Button>}
        <div className="flex gap-2">
          <DialogClose asChild><Button variant="ghost" disabled={busy}>Annuler</Button></DialogClose>
          <Button autoFocus disabled={busy} onClick={() => leave(false)}><Power/>Éteindre</Button>
        </div>
      </DialogFooter>
    </DialogContent>
  </Dialog>;
}

// The screen of the start: Osixia Atoll, or the organisation, at the top
// left, center between (the steps), the accessibility icon then
// « Éteindre », apart, at the top right; no clock, which À propos alone
// shows. framed: the start draws its veil, the whole screen; the locked
// screen, inside the window of the interface, transparent: the veil of its
// screen draws the same lights and waves, in the colours of the person.
// person: whose colours, else those of view.
export function Bare({children, view, organization, background, shutdown: canShutdown, setView, framed = true, person, center}: {children: ReactNode; view?: VaultView; organization?: Organization | null; background?: number; shutdown?: boolean; setView?: SetView; framed?: boolean; person?: string; center?: ReactNode}) {
  const header = <header className="relative z-10 flex h-18 shrink-0 items-center gap-2.5 px-8">
    <Brand organization={organization}/>
    {center && <div className="absolute left-1/2 -translate-x-1/2">{center}</div>}
    <div className="ml-auto flex items-center gap-2">
      {view && setView && view.mode !== 'locked' && <AccessibilityChoice view={view} setView={setView} hint="Accessibilité"><Button variant="ghost" size="icon" className={headerRound} aria-label="Accessibilité"><PersonStanding/></Button></AccessibilityChoice>}
      {view && setView && view.mode !== 'locked' && canShutdown && <Separator orientation="vertical" className="data-[orientation=vertical]:h-5"/>}
      {canShutdown && setView && <ShutdownDialog setView={setView} locked={view?.mode === 'locked'}><Button variant="outline" className={headerLeave}><Power/>Éteindre</Button></ShutdownDialog>}
    </div>
  </header>;
  const colour = person ?? view?.person;
  if (framed) return <Veil background={background} person={colour}>{header}{children}</Veil>;
  return <div className="relative flex h-full flex-col overflow-hidden text-foreground">
    {header}
    {children}
  </div>;
}

// A screen of the interface outside its window, in the frame of the start
// and of the locked screen: the screen of the shutdown (ShutdownScreen).
// framed, its veil, as in the preview; inside the window of the interface,
// its lights and waves.
// screen: the ref of the pane, that moves when its content changes
// (useScreenMotion), the lights and waves staying.
export function StartFrame({organization, framed, person, screen, children}: {organization: Organization | null; framed: boolean; person?: string; screen?: (node: HTMLElement | null) => void; children: ReactNode}) {
  return <Bare organization={organization} framed={framed} person={person}>
    <main className="relative flex min-h-0 flex-1 flex-col items-center overflow-auto px-10 pb-16">
      <StartPanel ref={screen} className="my-auto max-w-4xl">{children}</StartPanel>
    </main>
  </Bare>;
}

type Step = 'welcome' | 'admission' | 'protect' | 'secret';
const stepIcons: Record<Step, LucideIcon> = {welcome: OsixiaAtollLogo, admission: Ticket, protect: LockKeyhole, secret: RectangleEllipsis};
const stepNames: Record<Step, string> = {welcome: 'Bienvenue', admission: 'Code d’activation', protect: 'Protection', secret: 'Code de déverrouillage'};

// What the person chose so far at the first start, applied at its end only.
// useKey: the code chosen is that of the security key of the person.
interface Choices { secret: string; again: string; useKey: boolean }

// The first start, its steps led here: each reached may be seen again, by
// its name in the menu or « Retour », and nothing is done before
// « Terminer », which creates the vault with the secret chosen.
function FirstStart({view, setView}: {view: VaultView; setView: SetView}) {
  const steps: Step[] = [...(view.welcome ? ['welcome' as const] : []), ...(view.admission ? ['admission' as const] : []), ...(view.secret && view.keyOffered && !view.keyRequired ? ['protect' as const] : []), ...(view.secret ? ['secret' as const] : [])];
  const [at, setAt] = useState(0);
  const [reached, setReached] = useState(0);
  const [choices, setChoices] = useState<Choices>({secret: '', again: '', useKey: false});
  const [finishing, setFinishing] = useState(false);
  const step = steps[at];
  const go = (to: number) => { setAt(to); setReached(r => Math.max(r, to)); };
  const last = at === steps.length - 1;
  const finish = (c: Choices) => {
    setFinishing(true);
    void call<VaultView>('Finish', c.secret, (c.useKey || !!view.keyRequired) && !!view.keyOffered).then(next => {
      setView(next);
      // The vault did not form: back to its step, the error said there.
      if (next.error && next.mode === 'welcome') { setFinishing(false); setChoices(c => ({...c, secret: '', again: ''})); setAt(steps.indexOf('secret')); }
    });
  };
  const forward = (c: Choices) => last ? finish(c) : go(at + 1);
  const back = at > 0 ? () => go(at - 1) : undefined;
  const screen = useScreenMotion(step, steps, true);
  // The step of the code, by what protects the space: the code, or the key.
  const icon = step === 'secret' && view.keyOffered && (view.keyRequired || choices.useKey) ? KeyRound : stepIcons[step];
  return <StepsWindow view={view} setView={setView} label="Premier démarrage" steps={steps.map(s => stepNames[s])} at={at} reached={reached} busy={finishing} go={go} screen={screen} icon={icon}
    below={<StartOffLine offAt={view.startOffAt} battery={view.battery}/>}>
    {step === 'welcome' ? <Welcome organization={view.organization} organizationFile={!!view.organizationFile} exportPercent={view.organizationExport} islets={!!view.islets} last={last} busy={finishing} next={() => forward(choices)}/>
      : step === 'admission' ? <Admission view={view} setView={setView} last={last} busy={finishing} back={back} next={() => forward(choices)}/>
      : step === 'protect' ? <Protect useKey={choices.useKey} setUseKey={useKey => setChoices(c => ({...c, useKey, secret: '', again: ''}))} last={last} busy={finishing} back={back} next={() => forward(choices)}/>
      : <Secret view={view} setView={setView} first={{choices, setChoices, last, busy: finishing, back, next: forward}}/>}
  </StepsWindow>;
}

// At the first start, where a security key may serve and is not required:
// what will protect the space, before the code (ARCHITECTURE.md 6.0.1).
function Protect({useKey, setUseKey, last, busy, back, next}: {useKey: boolean; setUseKey: (useKey: boolean) => void; last: boolean; busy: boolean; back?: () => void; next: () => void}) {
  return <div className="flex min-h-full flex-1 flex-col">
    <Heading title="Comment ouvrir votre espace ?">Vos données ne s’ouvriront qu’ainsi, même si quelqu’un emporte cet ordinateur.</Heading>
    <div className="mt-9"><CodeKindCards useKey={useKey} disabled={busy} onChange={setUseKey}/></div>
    <Actions><StepButtons back={back} next={next} ready last={last} busy={busy}/></Actions>
  </div>;
}

// The icon of the step shown, for the disc of its heading.
const StepIcon = createContext<LucideIcon | null>(null);

// The screen of a series of steps, the first start's or the installation's
// (install-page.tsx), as the start: at the top, the steps, a line each,
// those reached to go back to, and where the person is; then
// « Accessibilité » and « Éteindre ». busy: nothing to go to, nor to turn
// off. screen: the ref of the pane that moves between steps. icon: that of
// the step, in the disc astride its pane. below: under the pane, outside
// it, the line of the start screen left alone (StartOffLine), at the first
// start; given, always, for the pane not to be drawn again when it shows.
export function StepsWindow({view, setView, steps, at, reached, busy, go, screen, icon, below, children}: {view: VaultView; setView: SetView; label?: string; steps: string[]; at: number; reached: number; busy: boolean; go: (to: number) => void; screen: (node: HTMLElement | null) => void; icon: LucideIcon; below?: ReactNode; children: ReactNode}) {
  const center = steps.length > 1 && <nav aria-label="Étapes" className="flex items-center gap-2">
    {steps.map((name, i) => <button key={name} type="button" aria-label={name} aria-current={i === at ? 'step' : undefined} disabled={busy || i > reached} onClick={() => go(i)}
      className={cn('h-1.5 w-7 rounded-full transition-colors outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:cursor-default',
        i === at ? 'bg-primary' : i <= reached ? 'bg-primary/45 hover:bg-primary/70' : 'bg-foreground/15')}/>)}
    <span className="ml-2 text-sm text-muted-foreground">Étape {at + 1} sur {steps.length}</span>
  </nav>;
  return <Bare view={view} organization={view.organization} background={view.background} shutdown={!busy} setView={setView} center={center}>
    <StepIcon.Provider value={icon}>
      <main className="relative flex min-h-0 flex-1 flex-col items-center overflow-auto px-10 pb-16">
        {below === undefined ? <StartPanel ref={screen} className="my-auto max-w-4xl">{children}</StartPanel>
          : <div className="my-auto flex w-full flex-col items-center"><StartPanel ref={screen} className="max-w-4xl">{children}</StartPanel>{below}</div>}
      </main>
    </StepIcon.Provider>
  </Bare>;
}

// The code a computer that asks it takes before the first start of a
// person: their activation code, or the code of the administrator, who may
// type it beside them. osixia-atoll-agent checks it and counts the wrong ones;
// accepted, the step stays done.
function Admission({view, setView, last, busy, back, next}: {view: VaultView; setView: SetView; last: boolean; busy: boolean; back?: () => void; next: () => void}) {
  const field = useId();
  const [code, setCode] = useState('');
  const [checking, setChecking] = useState(false);
  const waiting = view.retryAfter * 1000 > Date.now();
  // Their code right, the security key of the administrator asked too.
  const [askingKey, setAskingKey] = useState(false);
  const turn = useRef(0);
  const admit = (keyCode: string) => {
    const mine = ++turn.current;
    setChecking(true);
    void call<VaultView>('Admit', code, keyCode).then(answer => {
      if (mine !== turn.current) return;
      setChecking(false); setView(answer);
      setAskingKey(!!answer.adminKey);
      if (!answer.adminKey) setCode('');
      if (answer.admitted) next();
    });
  };
  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (view.admitted) { next(); return; }
    if (code.trim()) admit('');
  };
  if (askingKey) return <AdminKeyStep view={view} steps busy={checking} submit={admit} cancel={() => {
    turn.current++;
    setChecking(false); setAskingKey(false); setCode('');
    void call<VaultView>('CancelAdminKey').then(setView);
  }}/>;
  return <form className="flex flex-1 flex-col" onSubmit={submit}>
    <Heading title="Code d’activation">{view.admitted
      ? 'Code d’activation accepté.'
      : 'Tapez le code d’activation qu’on vous a remis. L’administrateur peut aussi taper le code administrateur à la place.'}</Heading>
    {!view.admitted && <div className={cn('mt-9 grid items-start gap-8', view.organization && 'lg:grid-cols-3')}>
      <div className={cn('grid gap-2', view.organization && 'lg:col-span-2')}>
        <Label htmlFor={field}>Code d’activation ou code administrateur</Label>
        <PasswordInput id={field} autoFocus autoComplete="off" value={code} disabled={checking || busy} onChange={event => setCode(event.target.value)}
          className="h-14 text-xl md:text-xl" aria-invalid={!!view.error}/>
        {waiting ? <p className="text-sm text-destructive" role="alert">Trop d’essais : réessayez à {new Date(view.retryAfter * 1000).toLocaleTimeString([], {hour: '2-digit', minute: '2-digit'})}.</p>
          : view.error ? <p className="text-sm text-destructive" role="alert">{view.error}</p>
          : <p className="text-sm text-muted-foreground">Un code d’activation a 24 caractères. Les tirets et les espaces ne comptent pas.</p>}
      </div>
      <SupportCard organization={view.organization}/>
    </div>}
    <Actions>
      {back && <Button type="button" variant="ghost" size="lg" disabled={checking || busy} onClick={back}>Retour</Button>}
      <Button type="submit" size="lg" className="px-8" disabled={checking || busy || waiting || !view.admitted && !code.trim()}>
        {(checking || busy) && <Spinner/>}{last && view.admitted ? 'Terminer' : 'Continuer'}
      </Button>
    </Actions>
  </form>;
}

// What the wait for the security key of the administrator says: what the
// computer does, then what to plug in, type and touch. instead: the key of
// the person, plugged in until then, gives it its place.
function adminKeyWords(view: VaultView, check: KeyCheck | null, busy: boolean, instead: boolean): string {
  if (view.adminKey === 'person') return 'Retirez la clé de l’administrateur, puis branchez celle de la personne. Touchez-la chaque fois qu’elle clignote.';
  if (busy) return 'Touchez la clé de sécurité de l’administrateur quand elle clignote.';
  switch (view.adminKey) {
    case 'starting': return 'Code administrateur accepté. La lecture de la clé de sécurité redémarre, patientez…';
    case 'failed': return 'La clé de sécurité ne peut pas être lue pour le moment, l’ordinateur réessaie. Si cela dure, redémarrez-le.';
    case 'ready': break;
    default: return 'Trop de temps a passé : tapez de nouveau le code administrateur.';
  }
  if (!check) return '\u00a0';
  if (check.error) return check.error;
  if (check.reading) return 'Lecture de la clé de sécurité…';
  if (check.plugged === 'several') return 'Plusieurs clés de sécurité sont branchées : laissez seulement celle de l’administrateur.';
  if (check.plugged !== 'one') return view.mode === 'locked' && check.inIslets?.length
    ? 'Branchez la clé de sécurité de l’administrateur. Si elle est déjà branchée, retirez-la et rebranchez-la.' : 'Branchez la clé de sécurité de l’administrateur.';
  return instead ? 'Branchez la clé de sécurité de l’administrateur à la place de celle de la personne, puis tapez son code.'
    : 'Tapez le code de la clé de sécurité de l’administrateur.';
}

// The security key of the administrator, asked after their right code where
// this computer requires it (ARCHITECTURE.md 12.10): the key plugged in,
// its code, then a touch; before, a wait if what reads it restarts.
// osixia-atoll-agent keeps the wait and ends it, given up or too long. steps:
// within the first start, under the disc of its step.
function AdminKeyStep({ref, view, steps, busy, instead = false, submit, cancel}: {ref?: (node: HTMLElement | null) => void; view: VaultView; steps?: boolean; busy: boolean; instead?: boolean; submit: (keyCode: string) => void; cancel: () => void}) {
  const call = useCall();
  const field = useId();
  const [keyCode, setKeyCode] = useState('');
  const checkKey = useCallback((seen: KeyCheck) => call<KeyCheck>('CheckKey', seen), [call]);
  const check = useKeyCheck(view.adminKey === 'ready' && !busy, checkKey);
  const line = adminKeyWords(view, check, busy, instead);
  const working = busy || view.adminKey === 'starting' || view.adminKey === 'failed' || view.adminKey === 'ready' && !!check?.reading;
  const typing = view.adminKey === 'ready' && !busy && keyReady(check);
  const title = 'Clé de sécurité de l’administrateur';
  const said = <span role="status">{line}</span>;
  return <form ref={ref} className="flex min-h-full flex-1 flex-col" onSubmit={event => {
    event.preventDefault();
    if (typing && keyCode) { submit(keyCode); setKeyCode(''); }
  }}>
    {steps ? <Heading title={title}>{said}</Heading> : <PersonHeading view={view} title={title} icon={KeyRound} waiting={working} live line={line}/>}
    <div className="mt-9 grid min-h-24 content-start gap-2">
      {typing ? <>
        <Label htmlFor={field}>Code de la clé de sécurité</Label>
        <PasswordInput id={field} autoFocus autoComplete="off" value={keyCode} onChange={event => setKeyCode(event.target.value)}/>
      </> : steps && working && <Spinner className="mx-auto size-8"/>}
      {view.error && !busy && <p className="text-sm text-destructive" role="alert">{view.error}</p>}
    </div>
    <Actions>
      <Button type="button" variant="ghost" size="lg" onClick={cancel}>Annuler</Button>
      {typing && <Button type="submit" size="lg" className={cn('px-8', fadeIn)} disabled={!keyCode}>Continuer</Button>}
    </Actions>
  </form>;
}

// The title of a screen and its few words, centred; the disc of its icon,
// or in a series of steps (StepsWindow) that of the step, astride its pane.
export function Heading({title, icon, children}: {title: ReactNode; icon?: LucideIcon; children?: ReactNode}) {
  const Icon = icon ?? useContext(StepIcon);
  return <StartTitle disc={Icon && <StartDisc><Icon className="size-10"/></StartDisc>} title={title}>{children}</StartTitle>;
}

// Under the pane of the locked screen, outside it, in one line: the
// battery that turns the computer off, else a work that ends before the
// space is protected, first, then, close under it, when the computer turns
// off by itself;
// above the line of the start screen left alone (StartOffLine), which
// gives way to the battery.
function LockDeadlineBelow({view}: {view: VaultView}) {
  if (view.mode !== 'locked') return null;
  if (view.battery?.offAt || view.battery?.turningOff) return <BatteryCountdown guard={view.battery} line/>;
  return <>
    {view.lockWaiting && <p role="status" className={cn('mt-6 flex items-center justify-center gap-2.5 text-[15px] text-muted-foreground', fadeIn)}><Hourglass aria-hidden className="size-4 shrink-0"/>Une tâche en cours se termine, puis votre espace sera protégé.</p>}
    {view.lockDeadline ? <LockDeadline deadline={view.lockDeadline} close={!!view.lockWaiting}/> : null}
  </>;
}

// When the computer locked closes the islets and turns off without the
// person: the time left, once a minute, never the hour, which À propos
// alone shows.
// close: under another line, near it.
function LockDeadline({deadline, close}: {deadline: number; close?: boolean}) {
  const [now, setNow] = useState(Date.now());
  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), 60_000);
    return () => clearInterval(timer);
  }, []);
  const minutes = Math.max(0, Math.ceil((deadline - now) / 60_000));
  const hours = Math.floor(minutes / 60), rest = minutes % 60;
  const left = minutes < 60 ? `${minutes} min` : rest ? `${hours} h ${rest}` : `${hours} h`;
  // Fading in when it appears, not when the minutes change.
  return <p className={cn('flex items-center justify-center gap-2.5 text-[15px] text-muted-foreground', close ? 'mt-2' : 'mt-6', fadeIn)}><Clock aria-hidden className="size-4 shrink-0"/>Sans retour dans {left}, l’ordinateur ferme vos îlots et s’éteint.</p>;
}

// « Qui êtes-vous ? »: the people of the computer, each by their name, in
// the order of the names; the one chosen is the person of this start, until
// it ends (ARCHITECTURE.md 6.0.1), then their secret.
export { personColors, personGradient };
export const initial = (name: string) => [...name.trim()][0]?.toLocaleUpperCase('fr-FR') ?? '?';

function Who({view, setView}: {view: VaultView; setView: SetView}) {
  const [choosing, setChoosing] = useState('');
  const choose = (id: string) => {
    setChoosing(id);
    void call<VaultView>('Choose', id).then(next => { setView(next); if (next.error) setChoosing(''); });
  };
  // As the other screens of the start: the disc with a person above the
  // title, then the people, without frame, lit on hover, a click choosing.
  return <div className="flex flex-col">
    <Heading icon={User} title="Qui êtes-vous ?"/>
    <ul className="mt-9 flex flex-wrap justify-center gap-4">
      {[...view.persons ?? []].sort((a, b) => a.name.localeCompare(b.name, 'fr-FR', {sensitivity: 'base', numeric: true}) || a.id.localeCompare(b.id)).map(p => <li key={p.id}>
        <button type="button" disabled={!!choosing} onClick={() => choose(p.id)}
          className="flex h-44 w-40 cursor-default flex-col items-center justify-center gap-4 rounded-xl text-[17px] font-medium transition-colors outline-none hover:bg-accent/60 focus-visible:ring-2 focus-visible:ring-ring/50 disabled:opacity-60">
          <span aria-hidden="true" className="flex size-20 items-center justify-center rounded-full text-3xl font-semibold text-white" style={{backgroundImage: personGradient(p.id)}}>
            {choosing === p.id ? <Spinner className="size-8"/> : initial(p.name)}
          </span>
          <span className="max-w-full truncate px-3">{p.name || 'Sans nom'}</span>
        </button>
      </li>)}
    </ul>
    {view.error && <p className="mt-4 text-center text-sm text-destructive" role="alert">{view.error}</p>}
  </div>;
}

// No space is opened while the computer cannot provide its vault.
function Missing({organization}: {organization: Organization | null}) {
  return <div className="flex flex-col">
    <Heading icon={LifeBuoy} title="Votre espace ne peut pas s’ouvrir">Cet ordinateur doit protéger vos données, mais il ne peut pas le faire. {helpDesk(organization) ? 'Votre assistance' : 'L’administrateur'} saura régler cela.</Heading>
    {helpDesk(organization) && <div className="mt-9 grid">
      <SupportCard organization={organization}/>
    </div>}
  </div>;
}

// Osixia Atoll installed but not answering, or not yet: no space opens. The
// window tries again by itself (VaultAPI.retryAgent) and starts again once
// it answers; the button only tries at once.
function Unavailable({setView}: {setView: (view: VaultView) => void}) {
  const [trying, setTrying] = useState(false);
  const retry = () => {
    setTrying(true);
    void call<VaultView>('Retry').then(setView).finally(() => setTrying(false));
  };
  return <div className="flex flex-col">
    <Heading icon={Hourglass} title="Votre espace ne peut pas encore s’ouvrir">Cet ordinateur n’est pas tout à fait prêt. Il réessaie tout seul ; si cela dure, redémarrez-le.</Heading>
    <Actions><Button size="lg" className="px-8" disabled={trying} onClick={retry}>{trying && <Spinner/>}Réessayer</Button></Actions>
  </div>;
}

// The buttons of a step, at the bottom: one that sets aside on the left,
// those that go back and on at the right.
export function Actions({aside, children}: {aside?: ReactNode; children: ReactNode}) {
  return <div className="mt-auto flex items-center gap-3 pt-8">
    {aside}
    <div className="ml-auto flex items-center gap-3">{children}</div>
  </div>;
}

function StepButtons({back, next, ready, last, busy}: {back?: () => void; next: () => void; ready: boolean; last: boolean; busy: boolean}) {
  return <>
    {back && <Button type="button" variant="ghost" size="lg" disabled={busy} onClick={back}>Retour</Button>}
    <Button type="submit" size="lg" className="px-8" disabled={busy || !ready} onClick={event => { event.preventDefault(); next(); }}>
      {busy && <Spinner/>}{last ? 'Terminer' : 'Continuer'}
    </Button>
  </>;
}

// What Osixia Atoll lets the person do, in three cards.
type Point = {icon: LucideIcon; title: string; text: ReactNode};
const welcome: Point[] = [
  {icon: TreePalm, title: 'Un îlot pour chaque usage', text: 'Internet, le travail, vos affaires personnelles : chacun a ses logiciels et ses fichiers.'},
  {icon: Fence, title: 'Ce qui arrive dans un îlot y reste', text: 'Un virus attrapé sur Internet ne touche ni vos autres îlots, ni cet ordinateur.'},
  {icon: Sailboat, title: 'Passez de l’un à l’autre', text: 'Côte à côte ou sur plusieurs écrans. Un fichier ne passe d’un îlot à l’autre que si vous le décidez.'},
];

// On a computer an organisation manages: the islets it prepared, when its
// policy makes or gives some, else what an islet is; and its help desk
// answers, with what the policy gives of it, or a word that says whom to
// turn to.
// The help desk, as À propos shows it: its name, or that of the
// organisation, and its hours, then its telephone and its address, each on
// its line with its icon, plain text that can be selected. Only what the
// administrator gave: no name made up.
// helpDesk: the organisation gave something of its help desk; else the
// administrator is whom to turn to.
const helpDesk = (o: Organization | null) => !!o && !!(o.support || o.phone || o.email || o.hours);
function supportText(organization: Organization): ReactNode {
  const {support, hours, phone, email} = organization;
  if (!helpDesk(organization)) return 'Demandez à l’administrateur.';
  if (!phone && !email && !hours) return 'Contactez votre assistance.';
  const name = support || organization.name;
  return <span className="mt-1 grid gap-2">
    {(name || hours) && <span className="grid gap-0.5">
      {name && <span>{name}</span>}
      {hours && <span>{hours}</span>}
    </span>}
    {phone && <span className="flex items-center gap-2 tabular-nums select-text"><Phone className="size-4 shrink-0"/>{phone}</span>}
    {email && <span className="flex items-center gap-2 break-all select-text"><Mail className="size-4 shrink-0"/>{email}</span>}
  </span>;
}

// The same card on each screen where help may be needed, on a computer an
// organisation manages. Without it, a field beside takes the whole width.
function SupportCard({organization}: {organization: Organization | null}) {
  if (!organization) return null;
  return <IconCard gradient icon={LifeBuoy} title="Besoin d’aide ?" className="h-auto">{supportText(organization)}</IconCard>;
}

function managedWelcome(organization: Organization, islets: boolean): Point[] {
  return [
    islets ? {icon: TreePalm, title: 'Vos îlots sont là', text: 'Retrouvez-les sur l’accueil. Ce qui se passe dans l’un ne touche ni les autres, ni cet ordinateur.'} : welcome[0],
    welcome[2],
    {icon: LifeBuoy, title: 'Besoin d’aide ?', text: supportText(organization)},
  ];
}

// The welcome: its title, what Osixia Atoll lets the person do in three
// cards, and one button.
function Welcome({organization, organizationFile, exportPercent, islets, last, busy, next}: {organization: Organization | null; organizationFile: boolean; exportPercent?: number; islets: boolean; last: boolean; busy: boolean; next: () => void}) {
  const points = organization ? managedWelcome(organization, islets) : welcome;
  return <>
    <Heading title={<>Bienvenue,<br/>votre nouvel atoll vous attend.</>}>
      {organization
        ? `${organization.name} a préparé cet ordinateur pour vous : chaque usage dans son îlot, chacun à l’abri des autres.`
        : 'Ici, chaque usage a son îlot, comme un petit ordinateur rien qu’à lui. Ce que vous y faites y reste.'}
    </Heading>
    <ul className="mt-12 grid gap-4 sm:grid-cols-3">
      {points.map(({icon, title, text}) => <li key={title}><IconCard gradient icon={icon} title={title}>{text}</IconCard></li>)}
    </ul>
    <Actions aside={organizationFile && <OrganizationFile disabled={busy} exportPercent={exportPercent}/>}>
      <Button autoFocus size="lg" className="px-8" disabled={busy} onClick={next}>{busy && <Spinner/>}{last ? 'Terminer' : 'Commencer'}</Button>
    </Actions>
  </>;
}

const fileKey = (f: USBFile) => `${f.busId}:${f.path}`;

// « Utiliser un fichier d’organisation », on a new computer: a file on a
// key, read and checked by osixia-atoll-agent, which takes it in place of
// the one of this computer, or says why not (ARCHITECTURE.md 6.0); taken,
// the window starts again with what it sets. The keys are searched again
// while it is open: a key plugged in shows its files without a click. The
// settings beside the file, copied from the key, say how far
// (exportPercent).
function OrganizationFile({disabled, exportPercent}: {disabled: boolean; exportPercent?: number}) {
  const id = useId();
  const [open, setOpen] = useState(false);
  const [files, setFiles] = useState<USBFile[] | null>(null);
  const [chosen, setChosen] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  useEffect(() => {
    if (!open) return;
    let stopped = false;
    let timer = 0;
    const search = async () => {
      try {
        const found = await call<{files: USBFile[]}>('OrganizationFiles');
        if (stopped) return;
        setFiles(found.files);
      } catch {
        if (stopped) return;
        setFiles(current => current ?? []);
      }
      if (!stopped) timer = window.setTimeout(() => void search(), 3000);
    };
    void search();
    return () => { stopped = true; window.clearTimeout(timer); };
  }, [open]);
  const file = files?.find(f => fileKey(f) === chosen) ?? null;
  const use = () => {
    if (!file) return;
    setBusy(true);
    setError('');
    call<VaultView>('UseOrganizationFile', file).catch((cause: unknown) => {
      setError(cause instanceof Error ? cause.message : String(cause));
      setBusy(false);
    });
  };
  return <Dialog open={open} onOpenChange={next => { if (!busy) { setOpen(next); setError(''); setChosen(''); setFiles(null); } }}>
    <DialogTrigger asChild disabled={disabled}><Button variant="ghost">Utiliser un fichier d’organisation</Button></DialogTrigger>
    <DialogContent>
      <DialogHeader>
        <DialogTitle>Utiliser un fichier d’organisation</DialogTitle>
        <DialogDescription>Celui que votre organisation vous a remis, sur une clé USB. Il règle cet ordinateur pour elle.</DialogDescription>
      </DialogHeader>
      {files === null && <p role="status" className="flex items-center gap-2 text-sm text-muted-foreground"><Spinner/>Recherche sur les clés USB…</p>}
      {files !== null && files.length === 0 && <p className="text-sm text-muted-foreground">Branchez la clé USB qui contient le fichier de votre organisation.</p>}
      {files !== null && files.length > 0 && <SettingsChoices aria-label="Fichiers trouvés sur les clés USB" disabled={busy} value={chosen} onValueChange={setChosen}>
        {files.map(f => <SettingsChoice key={fileKey(f)} id={`${id}-${fileKey(f)}`} value={fileKey(f)} title={<span className="break-all">{f.name}</span>}/>)}
      </SettingsChoices>}
      {busy && (exportPercent === undefined
        ? <p role="status" className="flex items-center gap-2 text-sm text-muted-foreground"><Spinner/>Lecture du fichier…</p>
        : <div className="grid gap-2">
          <p role="status" className="flex items-center gap-2 text-sm text-muted-foreground tabular-nums"><Spinner/>Copie des réglages de votre organisation… {exportPercent} %</p>
          <Progress value={exportPercent} aria-label="Copie des réglages de votre organisation"/>
        </div>)}
      {error && <p role="alert" className="text-sm text-destructive">{error}</p>}
      <DialogFooter>
        <DialogClose asChild><Button variant="ghost" disabled={busy}>Annuler</Button></DialogClose>
        <Button disabled={busy || !file} onClick={use}>Utiliser</Button>
      </DialogFooter>
    </DialogContent>
  </Dialog>;
}

// What the step of the secret takes from the first start: the choices
// kept between the steps, and where to go.
interface FirstSecret {
  choices: Choices; setChoices: (c: Choices) => void;
  last: boolean; busy: boolean; back?: () => void; next: (c: Choices) => void;
}

// The keyboard the secret is typed with, discreet beside its label: another
// layout gives other characters, and a secret other than the one meant.
function KeyboardChoice({view, setView, disabled}: {view: VaultView; setView: SetView; disabled: boolean}) {
  const call = useCall();
  const layouts = view.layouts ?? [];
  if (layouts.length === 0) return null;
  return <Select value={view.keyboard} disabled={disabled} onValueChange={layout => void call<VaultView>('SetKeyboard', layout).then(setView)}>
    <SelectTrigger aria-label="Clavier" className="-mr-2 h-8 w-auto gap-1.5 border-0 bg-transparent px-2 text-sm text-muted-foreground shadow-none hover:text-foreground dark:bg-transparent dark:hover:bg-transparent">
      <Keyboard/><SelectValue/>
    </SelectTrigger>
    <SelectContent align="end">{layouts.map(l => <SelectItem key={l.id} value={l.id}>{l.name}</SelectItem>)}</SelectContent>
  </Select>;
}

// The secret: typed to open the vault, or chosen for a new one, at once
// outside the first start, at its end within it.
const secretScreens = ['open', 'tpm', 'code', 'create', 'noting', 'key'] as const;

function Secret({view, setView, first}: {view: VaultView; setView: SetView; first?: FirstSecret}) {
  const call = useCall();
  const [own, setOwn] = useState({secret: '', again: '', useKey: false});
  const [busy, setBusy] = useState(false);
  const [now, setNow] = useState(Date.now());
  // The recovery code of the new vault, shown once the secret is chosen.
  const [noting, setNoting] = useState(false);
  // « Secret oublié ? »: the recovery code typed, then the new secret.
  // 'tpm': the administrator ends the wait of the TPM, after too many
  // wrong codes.
  const [forgot, setForgot] = useState<'code' | 'secret' | 'tpm' | null>(null);
  const [code, setCode] = useState('');
  // What the administrator does, their security key asked after their code.
  const [askingKey, setAskingKey] = useState<'RecoverByAdministrator' | 'ResetTPM' | null>(null);
  const turn = useRef(0);
  // Recovering by the administrator code rather than a recovery code, where
  // the administrator recovers the vaults; a vault made before still opens
  // by its recovery code.
  const [byAdministrator, setByAdministrator] = useState(!!view.administratorRecovers);
  const field = useId();
  const againField = useId();
  const codeField = useId();
  const secret = first ? first.choices.secret : own.secret;
  const again = first ? first.choices.again : own.again;
  const set = (change: {secret?: string; again?: string; useKey?: boolean}) => first ? first.setChoices({...first.choices, ...change}) : setOwn(o => ({...o, ...change}));
  const waitUntil = view.retryAfter * 1000;
  const waiting = waitUntil > now;
  // The seconds left, once a second, only while a try waits.
  useEffect(() => {
    if (!waiting) return;
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, [waiting]);
  const creating = (!!first && !view.existing) || view.mode === 'create' || forgot === 'secret';
  // The code of a security key: chosen for a new space, or that of the
  // key the space opens by.
  const useKey = creating ? !!view.keyOffered && (!!view.keyRequired || (first ? first.choices.useKey : own.useKey)) : !!view.key;
  // The key imposed where it cannot serve: no space made here.
  const keyMissing = creating && !!view.keyRequired && !view.keyOffered;
  const working = busy || !!first?.busy;
  const locked = view.mode === 'locked';
  // The key followed until one alone is plugged in, its code then asked,
  // or one to choose for it, typed twice.
  const checkKey = useCallback((seen: KeyCheck) => call<KeyCheck>('CheckKey', seen), [call]);
  const keyCheck = useKeyCheck(useKey && !askingKey, checkKey);
  const plugged = !useKey || keyReady(keyCheck);
  // The field of the code of a key, and its button, fade in once the key is
  // read after a wait, as the line that says it; at once when there from
  // the start.
  const waitedKey = useRef(false);
  if (useKey && !plugged) waitedKey.current = true;
  const arrive = waitedKey.current ? fadeIn : undefined;
  const chooseKeyCode = useKey && creating && !keyCheck?.hasCode;
  // Locked, the key an islet holds is taken back at once, the islet being
  // paused (ARCHITECTURE.md 11.6.1): the locked screen gives it back at the
  // unlock.
  const inIslets = locked && useKey ? (keyCheck?.inIslets ?? []).join(' ') : '';
  useEffect(() => { if (inIslets) void call('TakeKeys', inIslets.split(' ')); }, [inIslets, call]);
  // A code given to a key has the fewest characters of the policy; one it
  // has stays as it is.
  const minSecret = useKey ? chooseKeyCode ? Math.max(view.minKeyCode ?? 0, keyMinCode) : keyMinCode : view.minSecret ?? 0;
  const short = [...secret].length < Math.max(minSecret, 1);
  const twice = creating && (!useKey || chooseKeyCode);
  const different = twice && again !== '' && again !== secret;
  const ready = !working && !waiting && !keyMissing && plugged && !!secret && (!creating || (!short && (!twice || secret === again)));
  // A pending import is restored before starting the desktop.
  const send = (method: string, ...args: unknown[]) => {
    setBusy(true);
    void call<VaultView>(method, ...args).then(next => {
      setView(next);
      setNow(Date.now());
      if (next.error) {
        setBusy(false);
        setOwn(o => ({...o, secret: '', again: ''}));
        // Recovering, the code is what failed, unless it waits.
        if (forgot) { setForgot('code'); setCode(''); }
      }
    });
  };
  // What the administrator code allows here: first by the code alone, then,
  // where the computer requires their key, again with the code of that key.
  const administrator = (method: 'RecoverByAdministrator' | 'ResetTPM', keyCode = '') => {
    const mine = ++turn.current;
    setBusy(true);
    void call<VaultView>(method, ...(method === 'ResetTPM' ? [code] : [code, secret, useKey]), keyCode).then(next => {
      if (mine !== turn.current) return;
      setView(next);
      setNow(Date.now());
      if (next.adminKey) { setBusy(false); setAskingKey(method); return; }
      if (next.error) endKey(method);
      else if (method === 'ResetTPM') { setBusy(false); setAskingKey(null); setForgot(null); setCode(''); }
    });
  };
  // Back to the administrator code.
  const endKey = (method: 'RecoverByAdministrator' | 'ResetTPM') => {
    setBusy(false); setAskingKey(null); setCode('');
    if (method === 'ResetTPM') return;
    setOwn(o => ({...o, secret: '', again: ''}));
    setForgot('code');
  };
  const submit = (event?: FormEvent) => {
    event?.preventDefault();
    if (!ready) return;
    if (forgot === 'secret') { if (byAdministrator) administrator('RecoverByAdministrator'); else send('Recover', code, secret, useKey); return; }
    // A new vault: its recovery code first, to note; none where the
    // administrator recovers the vaults.
    if (creating && !noting && !view.administratorRecovers) { setNoting(true); return; }
    if (first) { first.next(first.choices); return; }
    if (creating) send('Create', secret, useKey);
    else send('Open', secret);
  };
  const seconds = Math.ceil((waitUntil - now) / 1000);
  const hint = waiting ? `Trop d’essais : réessayez dans ${seconds > 60 ? `${Math.ceil(seconds / 60)} min` : `${seconds} s`}.`
    : different ? 'Les deux codes ne sont pas les mêmes.' : view.error || (twice && minSecret > 0 ? `${minSecret} caractères au moins.` : '');
  const alert = waiting || different || !!view.error;
  // Opening, by a code or a key, what goes on is said under the heading
  // (PersonHeading), the spinner in its disc, not beside the words.
  const opening = !creating && busy;
  const status = busy ? <p className="flex items-center gap-2 text-base text-muted-foreground" role="status">
      <Spinner/>{useKey ? 'Touchez votre clé de sécurité chaque fois qu’elle clignote…'
        : forgot ? locked ? 'Enregistrement de votre nouveau code… cela peut prendre quelques secondes.' : 'Ouverture de votre espace avec votre nouveau code… cela peut prendre quelques secondes.'
        : creating ? 'Préparation de votre espace… cela peut prendre quelques secondes.' : locked ? 'Vérification de votre code…' : 'Ouverture de votre espace…'}
    </p>
    : hint && <p className={cn('text-sm', alert ? 'text-destructive' : 'text-muted-foreground')} role={alert ? 'alert' : undefined}>{hint}</p>;
  // Opening, the line under the heading says what to type: the label
  // stays for the screen reader only.
  const said = !creating && !forgot;
  const secretField = <div className={cn('grid gap-2', arrive)}>
    <div className={cn('flex items-center gap-3', said ? 'justify-end' : 'justify-between')}>
      <Label htmlFor={field} className={cn(said && 'sr-only')}>{useKey ? chooseKeyCode ? 'Choisissez un code pour votre clé de sécurité' : 'Code de votre clé de sécurité' : forgot ? 'Nouveau code de déverrouillage' : creating ? 'Code de déverrouillage' : 'Votre code de déverrouillage'}</Label>
      <KeyboardChoice view={view} setView={setView} disabled={working}/>
    </div>
    <PasswordInput id={field} autoFocus autoComplete={creating ? 'new-password' : 'current-password'} value={secret} disabled={working}
      onChange={event => set({secret: event.target.value})}/>
  </div>;
  // Its screens in the order they follow, each from the one before.
  const screen = useScreenMotion(askingKey ? 'key' : noting && secret ? 'noting' : forgot === 'tpm' ? 'tpm' : forgot === 'code' ? 'code' : creating ? 'create' : 'open', secretScreens);
  // The recovery code of the new vault, before going on.
  if (noting && secret) return <RecoveryCode ref={screen} view={view} setView={setView} title={view.forAdministrator ? 'Le code de secours, pour l’administrateur' : 'Votre code de secours'}
    text={view.forAdministrator
      ? 'Si le code de déverrouillage est oublié, ce code de secours le remplace. Il ne s’affichera qu’une fois : l’administrateur le note maintenant et le garde.'
      : 'Si vous oubliez votre code de déverrouillage, ce code de secours le remplace. Il ne s’affichera qu’une fois : notez-le maintenant.'}
    back={() => setNoting(false)} busy={working} last={first ? first.last : true} disc={!first}
    next={() => first ? first.next(first.choices) : send('Create', secret, useKey)}/>;

  if (askingKey) return <AdminKeyStep ref={screen} view={view} busy={busy} instead={askingKey === 'RecoverByAdministrator' && useKey}
    submit={keyCode => administrator(askingKey, keyCode)} cancel={() => {
      turn.current++;
      endKey(askingKey);
      void call<VaultView>('CancelAdminKey').then(setView);
    }}/>;

  // Too many wrong codes on this computer: the administrator types theirs
  // here, then the person tries hers again.
  if (forgot === 'tpm') return <form ref={screen} className="flex flex-col" onSubmit={event => { event.preventDefault(); if (code) administrator('ResetTPM'); }}>
    <PersonHeading view={view} title="Débloquer cet ordinateur" icon={UserCog} line="Trop de codes faux ont été essayés sur cet ordinateur. Le code administrateur le débloque, puis vous pourrez réessayer votre code de déverrouillage."/>
    <div className={cn('mt-9 grid items-start gap-8', view.organization && 'lg:grid-cols-3')}>
      <div className={cn('grid gap-2', view.organization && 'lg:col-span-2')}>
        <Label htmlFor={codeField}>Code administrateur</Label>
        <PasswordInput id={codeField} autoFocus autoComplete="off" value={code} disabled={working} onChange={event => setCode(event.target.value)}/>
        {view.error && <p className="text-sm text-destructive" role="alert">{view.error}</p>}
        {/* Under the field, as on « Bonjour ». */}
        <div className="mt-2 flex items-center justify-end gap-3">
          <Button type="button" variant="ghost" size="lg" disabled={working} onClick={() => { setForgot(null); setCode(''); }}>Retour</Button>
          <Button type="submit" size="lg" className="px-8" disabled={!code || working}>{working && <Spinner/>}Débloquer</Button>
        </div>
      </div>
      <SupportCard organization={view.organization}/>
    </div>
  </form>;

  // « Secret oublié ? » where the administrator recovers the vaults: they
  // type their code here.
  if (forgot === 'code' && byAdministrator) return <form ref={screen} className="flex flex-col" onSubmit={event => { event.preventDefault(); if (code) setForgot('secret'); }}>
    <PersonHeading view={view} title="Récupérer votre espace" icon={UserCog} line="Le code administrateur ouvre votre espace, puis vous choisirez un nouveau code de déverrouillage."/>
    <div className={cn('mt-9 grid items-start gap-8', view.organization && 'lg:grid-cols-3')}>
      <div className={cn('grid gap-2', view.organization && 'lg:col-span-2')}>
        <Label htmlFor={codeField}>Code administrateur</Label>
        <PasswordInput id={codeField} autoFocus autoComplete="off" value={code} onChange={event => setCode(event.target.value)}/>
        {(waiting || view.error) && <p className="text-sm text-destructive" role="alert">{hint}</p>}
        {/* Under the field, as on « Bonjour ». */}
        {/* On the left, another way to recover; on the right, going back or on. */}
        <div className="mt-2 flex items-center justify-between gap-3">
          <Button type="button" variant="ghost" className="-ml-3" onClick={() => { setByAdministrator(false); setCode(''); }}>J’ai un code de secours</Button>
          <div className="flex items-center gap-3">
            <Button type="button" variant="ghost" size="lg" onClick={() => { setForgot(null); setCode(''); }}>Retour</Button>
            <Button type="submit" size="lg" className="px-8" disabled={!code || waiting}>Continuer</Button>
          </div>
        </div>
      </div>
      <SupportCard organization={view.organization}/>
    </div>
  </form>;

  // « Secret oublié ? »: the code the computer gave to note (at the creation
  // of the vault, after a recovery, or at an opening that made a new one),
  // whatever the code of unlocking, a security key included; or, on a
  // computer an organisation manages, the help it gives.
  if (forgot === 'code') return <form ref={screen} className="flex flex-col" onSubmit={event => { event.preventDefault(); if (code.trim()) setForgot('secret'); }}>
    <PersonHeading view={view} title="Utilisez votre code de secours" icon={NotebookPen} line={view.forAdministrator
      ? 'L’administrateur de cet ordinateur le garde : demandez-le-lui. Il ne sert qu’une fois : un nouveau code de secours s’affichera juste après, à lui remettre.'
      : 'C’est le code de 24 caractères que cet ordinateur vous a demandé de noter. Il ne sert qu’une fois : vous en recevrez un nouveau juste après.'}/>
    <div className={cn('mt-9 grid items-start gap-8', view.organization && 'lg:grid-cols-3')}>
      <div className={cn('grid gap-2', view.organization && 'lg:col-span-2')}>
        <Label htmlFor={codeField}>Code de secours</Label>
        <Input id={codeField} autoFocus autoComplete="off" spellCheck={false} value={code} onChange={event => setCode(event.target.value)}
          className="h-14 font-mono text-xl tracking-widest uppercase md:text-xl"/>
        {waiting || view.error ? <p className="text-sm text-destructive" role="alert">{hint}</p>
          : <p className="text-sm text-muted-foreground">24 caractères. Les tirets et les espaces ne comptent pas.</p>}
      </div>
      <SupportCard organization={view.organization}/>
    </div>
    <Actions>
      <Button type="button" variant="ghost" size="lg" onClick={() => { setForgot(null); setCode(''); }}>Retour</Button>
      <Button type="submit" size="lg" className="px-8" disabled={!code.trim() || waiting}>Continuer</Button>
    </Actions>
  </form>;

  const provisional = view.provisionalLock && (view.firstStartFailed ? <FirstStartFailed/> : <ProvisionalLock/>);

  // At the next starts: « Bonjour », or the name of the person, then the
  // secret; locked, the same code, under the same name (ARCHITECTURE.md
  // 11.1.3).
  if (!creating) return <form ref={screen} onSubmit={submit} className="grid gap-6">
    <PersonHeading view={view} waiting={opening || !!keyCheck?.reading} awaitsKey={!plugged && !!keyCheck} live={!plugged || opening}
      line={!plugged ? keyCheck?.error || keyWaitWords(keyCheck, locked ? 'pour le déverrouiller' : 'pour ouvrir votre espace')
      : opening ? useKey ? 'Touchez votre clé de sécurité chaque fois qu’elle clignote.' : locked ? 'Vérification de votre code…' : 'Ouverture de votre espace…'
      : useKey ? 'Saisissez le code de votre clé de sécurité.' : 'Saisissez votre code de déverrouillage.'}/>
    <div className="mt-3 grid gap-4">
      {!locked && provisional}
      {/* The key waited for, what keeps it from serving, or the touch it
          waits for, is said under the title. */}
      {plugged && secretField}
      {!opening && status}
      <div className="flex items-center justify-between gap-3">
        {view.tpmWaiting
          ? <Button type="button" variant="ghost" className="-ml-3" disabled={working} onClick={() => { setForgot('tpm'); setCode(''); }}>Débloquer cet ordinateur</Button>
          : <Button type="button" variant="ghost" className="-ml-3" disabled={working} onClick={() => setForgot('code')}>{plugged ? 'Code oublié ?' : 'Clé perdue ou abîmée ?'}</Button>}
        {/* The key not ready, nothing to open with yet: the button comes
            with the field of its code. */}
        {plugged && <Button type="submit" size="lg" className={cn('px-8', arrive)} disabled={!ready}>{locked ? 'Déverrouiller' : 'Ouvrir'}</Button>}
      </div>
    </div>
  </form>;

  const createTitle = forgot ? 'Choisissez un nouveau code de déverrouillage' : 'Choisissez votre code de déverrouillage';
  const createText = forgot ? 'Il remplacera le code de déverrouillage que vous avez oublié.'
    : 'Ce code ouvre votre espace au démarrage et quand cet ordinateur est verrouillé.';
  return <form ref={screen} onSubmit={submit} className="flex min-h-full flex-1 flex-col">
    {/* In the steps of the first start, their heading; elsewhere, the
        disc of the person, as « Bonjour ». */}
    {first ? <Heading title={createTitle}>{createText}</Heading>
      : <PersonHeading view={view} title={createTitle} icon={RectangleEllipsis} line={createText}></PersonHeading>}
    <div className="mt-9 grid items-start gap-8 lg:grid-cols-3">
      <div className="grid gap-5 lg:col-span-2">
        {provisional}
        {!first && view.keyOffered && !view.keyRequired && <CodeKindChoice useKey={useKey} disabled={working} onChange={next => set({useKey: next, secret: '', again: ''})}/>}
        {keyMissing ? <Alert className={startWarning}><TriangleAlert/><AlertDescription>{keyUnavailable(view.keyRequiredBy)}</AlertDescription></Alert>
          : plugged ? secretField : <KeyPlug check={keyCheck}/>}
        {!keyMissing && plugged && twice && <div className={cn('grid gap-2', arrive)}>
          <Label htmlFor={againField}>Encore une fois</Label>
          <PasswordInput id={againField} autoComplete="new-password" value={again} disabled={working} onChange={event => set({again: event.target.value})} aria-invalid={different}/>
        </div>}
        {status}
      </div>
      {useKey
        ? <IconCard gradient icon={Lightbulb} title="Avec votre clé de sécurité" className="h-auto">Branchez-la, tapez son code, puis touchez-la chaque fois qu’elle clignote. Au démarrage, vous taperez ce même code, clé branchée.</IconCard>
        : <IconCard gradient icon={Lightbulb} title="Comment choisir mon code ?" className="h-auto">Une petite phrase se retient mieux qu’un mot compliqué. Ne le notez pas près de cet ordinateur.</IconCard>}
    </div>
    {forgot ? <Actions>
        <Button type="button" variant="ghost" size="lg" disabled={working} onClick={() => setForgot('code')}>Retour</Button>
        <Button type="submit" size="lg" className="px-8" disabled={!ready}>{busy && <Spinner/>}Continuer</Button>
      </Actions>
      : first
      ? <Actions>
        <StepButtons back={first.back} next={() => submit()} ready={ready} last={first.last} busy={first.busy}/>
      </Actions>
      : <Actions>
        <Button type="submit" size="lg" className="px-8" disabled={!ready}>Continuer</Button>
      </Actions>}
  </form>;
}

// At the next starts: « Bonjour », or the name of the person, in their
// colour when the computer has several; locked, the same name, or
// « Ordinateur verrouillé » (ARCHITECTURE.md 11.1.3). Under it, in grey,
// what to type (line), after « Ordinateur verrouillé. » under a name.
// waiting: the spinner in the disc, in place of its initial or icon, while
// the computer works; awaitsKey: a key, while it waits for the person to
// plug theirs in; live: the line said again by the screen reader as it
// changes. title and icon, in place of the name and its initial: what the
// screen is about (« Batterie trop faible »).
function PersonHeading({view, line, waiting, awaitsKey, live, title, icon: Icon, children}: {view: VaultView; line?: string; waiting?: boolean; awaitsKey?: boolean; live?: boolean; title?: string; icon?: LucideIcon; children?: ReactNode}) {
  const named = view.personName;
  const locked = view.mode === 'locked';
  const text = [locked && named && !title && 'Ordinateur verrouillé.', line].filter(Boolean).join(' ');
  const fade = useChangeFade(line ?? '');
  return <StartTitle disc={<StartDisc person={view.person}>
      {waiting ? <Spinner className="size-10"/> : Icon ? <Icon className="size-10"/> : awaitsKey ? <KeyRound className="size-10"/> : named ? <span className="text-4xl font-semibold">{initial(named)}</span> : <User className="size-10"/>}
    </StartDisc>} title={title || named || (locked ? 'Ordinateur verrouillé' : 'Bonjour')}>
    {/* A line that replaces another fades in, once; the paragraph stays,
        for the screen reader to say it. */}
    {text && <p role={live ? 'status' : undefined}><span key={text} className={fade}>{text}</span></p>}
    {children}
  </StartTitle>;
}

// A recovery code, in groups of four characters to copy without mistake.
// Empty, the frame keeps its size, the groups held by invisible ones, a
// spinner over them: the code fades in without moving the page.
function CodeGroups({code}: {code: string}) {
  const groups = code ? code.match(/.{1,4}/g) ?? [] : Array(6).fill('0000');
  return <div role="group" aria-label={code ? `Code de secours : ${groups.join(' ')}` : undefined}
    className="relative grid grid-cols-3 justify-center gap-x-8 gap-y-3 rounded-xl border border-foreground/18 px-6 py-7 text-center font-mono text-3xl font-medium tracking-[0.12em]">
    {groups.map((group, i) => <span key={`${code ? 'code' : 'empty'}-${i}`} aria-hidden className={code ? 'motion-safe:animate-in motion-safe:fade-in motion-safe:duration-500' : 'invisible'}>{group}</span>)}
    {!code && <p className="absolute inset-0 flex items-center justify-center gap-2 font-sans text-base font-normal tracking-normal text-muted-foreground" role="status"><Spinner/>Préparation de votre code…</p>}
  </div>;
}

// The recovery code to note, shown once (ARCHITECTURE.md 6.0.1): the person
// says they noted it before going on. It may be printed on nothing here:
// written by hand, and kept away from this computer.
// disc: the heading of « Bonjour », the disc of the person, outside the
// steps of the first start.
function RecoveryCode({ref, view, setView, title, text, back, next, busy = false, last, disc}: {ref?: (node: HTMLElement | null) => void; disc?: boolean; view: VaultView; setView: SetView; title: string; text: string; back?: () => void; next: () => void; busy?: boolean; last?: boolean}) {
  const call = useCall();
  const [noted, setNoted] = useState(false);
  const [qr, setQR] = useState<{size: number; path: string} | null>(null);
  const id = useId();
  // Drawn only when asked, and forgotten with the code.
  useEffect(() => setQR(null), [view.recoveryCode]);
  // The code of the new vault, asked of osixia-atoll-agent once shown.
  useEffect(() => { if (!view.recoveryCode) void call<VaultView>('RecoveryCode').then(setView); }, [view.recoveryCode, setView]);
  return <div ref={ref} className="flex min-h-full flex-1 flex-col">
    {disc ? <PersonHeading view={view} title={title} icon={NotebookPen} line={text}/> : <Heading title={title}>{text}</Heading>}
    <div className="mt-9 grid items-start gap-8 lg:grid-cols-3">
      <div className="grid gap-5 lg:col-span-2">
        <CodeGroups code={view.recoveryCode}/>
        {/* The QR code in a dialog, the page staying as it is: shown the
            time to scan it, forgotten once closed. */}
        {/* Kept in its place until the code comes, not to move the page. */}
        <Button type="button" variant="ghost" className={cn('-ml-3 w-fit', !view.recoveryCode && 'invisible')} disabled={busy || !view.recoveryCode} onClick={() => void call<{size: number; path: string}>('RecoveryQR').then(setQR)}>Afficher en QR code</Button>
        <Dialog open={!!qr && qr.size > 0 && !!view.recoveryCode} onOpenChange={open => { if (!open) setQR(null); }}>
          <DialogContent className="gap-6 p-8 sm:max-w-md">
            <DialogHeader className="items-center text-center sm:text-center">
              <DialogTitle className="text-lg">{view.forAdministrator ? 'Le code de secours en QR code' : 'Votre code de secours en QR code'}</DialogTitle>
              <DialogDescription className="text-pretty">Scannez-le avec votre téléphone pour garder le code dans ses notes. Ne le laissez pas à la vue des autres : il se lit aussi de loin.</DialogDescription>
            </DialogHeader>
            {/* On its white, which a phone needs, without other frame. */}
            {qr && <svg role="img" aria-label="Code de secours en QR code" viewBox={`0 0 ${qr.size} ${qr.size}`} className="mx-auto size-72 rounded-2xl bg-white p-4" shapeRendering="crispEdges">
              <path d={qr.path} fill="#000"/>
            </svg>}
            <DialogClose asChild><Button type="button" size="lg" className="w-full">Terminé</Button></DialogClose>
          </DialogContent>
        </Dialog>
        <div className="flex items-center gap-3">
          <Checkbox id={id} className="size-5" checked={noted} disabled={!view.recoveryCode || busy} onCheckedChange={value => setNoted(value === true)}/>
          <Label htmlFor={id} className="text-base font-normal">{view.forAdministrator ? 'L’administrateur a noté ce code' : 'J’ai noté ce code et je le range loin de cet ordinateur'}</Label>
        </div>
        {view.error && <p className="text-sm text-destructive" role="alert">{view.error}</p>}
      </div>
      <IconCard gradient icon={Lightbulb} title="Où le ranger ?" className="h-auto">{view.forAdministrator
        ? 'Avec ceux des autres personnes de cet ordinateur, loin de lui. Si vous oubliez votre code de déverrouillage, c’est l’administrateur qui vous aidera.'
        : 'Sur une feuille, chez vous ou avec vos papiers importants. Pas dans la sacoche ni sous cet ordinateur : celui qui l’emporterait aurait aussi le code.'}</IconCard>
    </div>
    <Actions>
      {back && <Button type="button" variant="ghost" size="lg" disabled={busy} onClick={back}>Retour</Button>}
      <Button size="lg" className="px-8" disabled={!noted || busy} onClick={next}>{busy && <Spinner/>}{last ? 'Terminer' : 'Continuer'}</Button>
    </Actions>
  </div>;
}

function Restore({view, setView}: {view: VaultView; setView: SetView}) {
  const percent = view.total > 0 ? Math.min(100, Math.round(view.done / view.total * 100)) : 0;
  // As the other screens of the start: the blocks apart, the buttons at the
  // distance of Actions alone.
  if (view.moving) return <div className="flex flex-col">
    <RestoreHeading view={view} title="Reprise de vos données">Gardez l’ordinateur allumé jusqu’à la fin.</RestoreHeading>
    {/* The percent close under its bar, as on the screen of the shutdown. */}
    <div className="mt-9 grid gap-2.5">
      <Progress value={view.total > 0 ? percent : null} aria-label="Reprise de vos données"/>
      <p className="text-sm text-muted-foreground tabular-nums" role="status">{view.total > 0 ? `${percent} %` : 'Préparation…'}</p>
    </div>
    {view.canCancelImport && <Actions><Button variant="outline" size="lg" onClick={() => void call<void>('CancelRestore')}>Interrompre la reprise</Button></Actions>}
  </div>;
  return <div className="flex flex-col">
    <RestoreHeading view={view} alert title="Reprise interrompue">{view.error}</RestoreHeading>
    <Actions>
      <Button size="lg" className="px-8" onClick={() => void call<VaultView>('RetryRestore').then(setView)}>Réessayer</Button>
    </Actions>
  </div>;
}

// As the heading of the start (PersonHeading): the disc in the colour of the
// person when the computer has several, else in the gradient of Osixia
// Atoll; alert: its line said at once by the screen reader.
function RestoreHeading({view, title, alert, children}: {view: VaultView; title: string; alert?: boolean; children?: ReactNode}) {
  return <StartTitle disc={<StartDisc person={view.person}><FolderLock className="size-10"/></StartDisc>} title={title} alert={alert}>{children}</StartTitle>;
}

// The heading of a screen of the start: the disc with its icon, or turning
// while waiting, astride its pane, above the title and its line.
// ProvisionalLock says that the start of this computer is not protected:
// its TPM opens it whatever starts (ARCHITECTURE.md 6.0.1).
function ProvisionalLock() {
  return <Alert className={startWarning}><TriangleAlert/><AlertDescription>La protection du démarrage de cet ordinateur n’est pas active. Activez Secure Boot dans ses réglages de démarrage, puis redémarrez, ou demandez à l’administrateur.</AlertDescription></Alert>;
}

// FirstStartFailed says that the first start of this computer could not
// finish the protection of its disk (ARCHITECTURE.md 6.0.1): someone has
// to look at it.
function FirstStartFailed() {
  return <Alert className={startWarning}><TriangleAlert/><AlertDescription>Cet ordinateur n’arrive pas à terminer la protection de son disque. Demandez à l’administrateur.</AlertDescription></Alert>;
}

export function DiscHeading({icon: Icon, waiting, title, alert, children}: {icon: LucideIcon; waiting?: boolean; title: string; alert?: boolean; children?: ReactNode}) {
  return <StartTitle disc={<StartDisc>{waiting ? <Spinner className="size-10"/> : <Icon className="size-10"/>}</StartDisc>} title={title} alert={alert}>{children}</StartTitle>;
}
