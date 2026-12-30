import { createContext, useContext, useEffect, useLayoutEffect, useRef, useState, type ReactNode } from 'react';
import { Battery as BatteryIcon, Bluetooth, Camera, Clipboard, ClipboardCopy, ClipboardPaste, Plane, Power, RotateCcw, TriangleAlert, UserCog, CameraOff, ChevronDown, EthernetPort, FileUp, Globe, Mic, MicOff, PackageCheck, Usb, VolumeX, Wifi, WifiHigh, WifiLow, WifiOff, WifiZero, Zap } from 'lucide-react';
import { OsixiaAtollLogo } from '@/components/osixia-atoll-logo';
import { api, barApi, onBar, onBarWake, type State, type BarEnvironment, type BarIndicators, type BarInfo, type BarLink, type BarSnapshot, type BarState, type BarTarget } from '@/bridge';
import { TunnelShield, type ShieldState } from '@/components/network-control';
import { batteryIcon, duration, ProfileMark, profileWords, sourceTitles } from '@/components/energy-control';
import { EnvironmentPlaceholder } from '@/components/environment-placeholder';
import { EnvironmentIcon } from '@/components/environment-label';
import { ScreenBackdrop } from '@/components/screen-backdrop';
import { returningWords } from '@/components/inputs-returning';
import { Veil } from '@/components/veil';
import { holdDecorations, restDecorations, wakeDecorations } from '@/hooks/use-decorations';
import { operationTitles } from '@/lib/environments';
import { adminMinutes } from '@/lib/admin';
import { volumeIcon } from '@/lib/volume';
import { cn } from '@/lib/utils';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Separator } from '@/components/ui/separator';
import { Spinner } from '@/components/ui/spinner';
import { Item, ItemContent, ItemGroup, ItemMedia, ItemTitle } from '@/components/ui/item';
import { ScrollArea } from '@/components/ui/scroll-area';

// An update without logo keeps the one the bar has: the logo is only sent
// when it changes (BarApp.emit).
function keepLogo(next: BarSnapshot, current: BarSnapshot | null): BarSnapshot {
  if (next.state.organizationLogo !== undefined) return next;
  return {...next, state: {...next.state, organizationLogo: current?.state.organizationLogo ?? ''}};
}

// How long the waves of a bar or a background drift after a change.
const wavesRest = 5_000;

// Page of a bar process: the Osixia Atoll bar of one screen, or in development the
// placeholder environment under it.
export function BarRoot() {
  const [info, setInfo] = useState<BarInfo | null>(null);
  const [snapshot, setSnapshot] = useState<BarSnapshot | null>(null);
  useEffect(() => {
    const off = onBar(next => setSnapshot(current => keepLogo(next, current)));
    void barApi().Info().then(setInfo);
    // A state pushed meanwhile is newer than the snapshot.
    void barApi().Snapshot().then(s => setSnapshot(current => current ?? s));
    return off;
  }, []);
  const mode = info?.mode;
  // High contrast, the bar, the veil and the background alike.
  const contrast = snapshot?.connected && snapshot.state.highContrast;
  useEffect(() => {
    if (contrast) document.documentElement.dataset.contrast = 'high';
    else delete document.documentElement.dataset.contrast;
  }, [contrast]);
  // The page paints the veil: the body has no background.
  const veil = info?.mode === 'veil';
  useEffect(() => { document.body.classList.toggle('bg-transparent', veil); }, [veil]);
  // The waves of the background rest after a while without change, and go
  // on when the environment of the screen changes or the mouse comes over
  // them; the bar has none, only the line of the colour of its islet. Those
  // of the veil follow the page of the interface, open above it: they keep
  // drifting.
  // The backgrounds of the screens without islet drift together: the mouse
  // over one wakes the others (BarAPI.Wake), which never pass it on. So do
  // the veils of the start, with its window (veil.tsx, vault-main.tsx).
  const rests = mode === 'backdrop';
  useEffect(() => {
    if (rests) restDecorations(wavesRest, mode === 'backdrop' ? () => void barApi().Wake().catch(() => {}) : undefined);
  }, [rests, mode]);
  useEffect(() => mode === 'backdrop' || mode === 'veil' ? onBarWake(() => { wakeDecorations(true); }) : undefined, [mode]);
  const shown = snapshot?.connected && info ? JSON.stringify(snapshot.state.shown?.[info.output] ?? null) : '';
  useEffect(() => { if (rests) wakeDecorations(); }, [rests, shown]);
  // Behind the full interface, on a screen without environment, the veil only
  // covers the bar: the waves seen around the interface are those of the
  // background, which stay awake while it is open.
  const behind = mode === 'backdrop' && !!snapshot?.connected && !!snapshot.state.osixiaAtoll;
  useEffect(() => { if (rests) holdDecorations(behind); }, [rests, behind]);
  if (!info || !snapshot) return null;
  if (info.mode === 'placeholder') return <EnvironmentPlaceholder output={info.output} snapshot={snapshot}/>;
  if (info.mode === 'veil') return <Veil output={info.output} snapshot={snapshot}/>;
  if (info.mode === 'backdrop') return <ScreenBackdrop output={info.output} snapshot={snapshot}/>;
  return <OsixiaAtollBar output={info.output} snapshot={snapshot}/>;
}

// The sizes of the bar, in one place: its words, beside its icons of
// 16 px; the icons of its labels and the chevrons, smaller, those of the
// islet and of Osixia Atoll in their badges as large as the others; the height of what it draws,
// its buttons as they are hovered, its labels, its badges and the status
// capsule, 4 px from the top and the bottom of the bar. Before: text-xs,
// size-3 everywhere in the badges (the spinner size-2.5), and h-6 for the buttons, h-5 for the
// labels, h-[22px] for the capsule, the badges as tall as their words. The
// areas that take a click do not depend on them (toBarEdges).
const barText = 'text-[13px]';
const smallIcon = 'size-3.5';
const shapeHeight = 'h-5';
// The chevrons, 1 px lower than the middle: the words, without capitals
// nor descenders, sit below the middle of their line. Before: smallIcon.
const chevron = cn(smallIcon, 'translate-y-px');
const badgeText = cn(barText, shapeHeight, 'py-0 [&>svg]:size-3.5 [&>svg:not(.lucide-chevron-down)]:size-4');

// The environment shown on the screen, in its colour. The bar is drawn by the
// host outside the environments: this badge is the reference of the screen.
// An operation under way turns in its place and is said after its name, on
// the screens an environment opens on while it opens. On a screen without
// environment, it says what its click does: choose what to show there.
export function EnvironmentBadge({environment}: {environment?: BarEnvironment}) {
  if (!environment) return <Badge variant="ghost" className={cn('gap-0.5', badgeText)}>Afficher<ChevronDown className={chevron}/></Badge>;
  return <Badge variant="ghost" className={cn('gap-1.5 pr-1.5', badgeText)}>
    {environment.operation
      ? <Spinner className="size-4" style={{color: environment.color || undefined}}/>
      : <EnvironmentIcon environment={environment} className="size-4"/>}
    {environment.name}{environment.operation && ` · ${operationTitles[environment.operation].toLowerCase()}`}
    <ChevronDown className={cn(chevron, 'opacity-70')}/>
  </Badge>;
}

// A click of the bar; source names the send of files whose icon it is.
function open(target: BarTarget, source?: string) {
  void (source ? barApi().OpenFiles(source) : barApi().Open(target)).catch(() => {});
}

// The view open under this bar; for the files, the send it shows.
const OpenTarget = createContext<{target?: BarTarget; source?: string}>({});

// Thrown into a top corner, the pointer still hits the first and the last
// button of the bar: their area reaches the edge of the screen, over the
// padding of the bar (px-1), and its whole height, without changing how they
// look; the bar clips what goes beyond.
const toLeftEdge = "relative before:absolute before:-inset-y-8 before:-left-1 before:right-0 before:content-['']";
const toRightEdge = "relative before:absolute before:-inset-y-8 before:left-0 before:-right-1 before:content-['']";

// Every button of the bar takes a click on the whole height of the bar, from
// the edge of the screen down, as in GNOME, whatever the size of its drawing
// (a pill of 20 pixels): an area wider than the 24 pixels of WCAG 2.5.8 for
// whoever aims less surely, and the top of the screen, where the pointer
// stops by itself. Two pixels wider on each side, less than the space
// between two buttons (gap-1): the areas never overlap.
const toBarEdges = "relative before:absolute before:-inset-y-8 before:-left-0.5 before:-right-0.5 before:content-['']";

// A button of the bar: on hover, it lightens what is behind it, the waves
// included, in both themes.
function Indicator({label, target, source, className, activeClassName = 'bg-foreground/15 text-foreground', children}: {label: string; target: BarTarget; source?: string; className?: string; activeClassName?: string; children: ReactNode}) {
  const {target: opened, source: openSource} = useContext(OpenTarget);
  const active = opened === target && (!source || openSource === source) || target === 'attention' && (opened === 'usb' || opened === 'bluetooth' || opened === 'camera');
  return <Button variant="ghost" size="sm" className={cn(toBarEdges, barText, shapeHeight, 'gap-1 px-1.5 font-normal hover:bg-foreground/15 hover:text-foreground has-[>svg]:px-1.5 dark:hover:bg-foreground/15', className, active && activeClassName)} aria-label={label} aria-expanded={active} onClick={() => open(target, source)}>
    {children}
  </Button>;
}



// What the shield of the private networks of the environment says, in the
// bar.
const privateTitles: Record<ShieldState, string> = {
  waiting: 'Réseaux privés · en attente',
  verified: 'Réseaux privés · vérifiés', on: 'Réseaux privés · connectés', connecting: 'Réseaux privés · connexion en cours',
  warning: 'Réseaux privés · une page ne répond pas', failed: 'Réseaux privés · une connexion ne fonctionne pas', off: 'Réseaux privés · en attente',
};



// A label of the bar (ARCHITECTURE.md 10.7): what waits for the person's
// choice, the only words of the bar besides the names, in solid violet, the
// one coloured thing of the bar; a click opens its compact view, where its
// question waits.
const solid = 'bg-primary/85 text-primary-foreground';
function Label({label, target, source, icon, children, trailing}: {label: string; target: BarTarget; source?: string; icon?: ReactNode; children: ReactNode; trailing?: ReactNode}) {
  return <Indicator label={label} target={target} source={source} activeClassName={solid} className={cn(shapeHeight, 'gap-1.5 rounded-full bg-primary px-2 text-primary-foreground hover:bg-primary/85 hover:text-primary-foreground has-[>svg]:px-2 dark:hover:bg-primary/85')}>
    {icon}<span className="whitespace-nowrap">{children}</span>{trailing}
  </Indicator>;
}

// What the label of a device waiting for a choice calls it, by its kind,
// known to the computer: never the name the device gives itself.
const waitingWords: Record<string, string> = {
  storage: 'Clé USB', keyboard: 'Clavier', mouse: 'Souris', audio: 'Casque', printer: 'Imprimante',
  smartcard: 'Lecteur de carte', phone: 'Téléphone', network: 'Adaptateur réseau', dock: 'Station d’accueil',
};
function waitingLabel(bus: 'usb' | 'bluetooth', waiting?: string) {
  const [from, kind] = (waiting ?? '').split('/');
  const word = from === bus ? waitingWords[kind] : undefined;
  return `${word ?? (bus === 'usb' ? 'Périphérique USB' : 'Périphérique Bluetooth')} en attente`;
}

// The administrator mode open (ARCHITECTURE.md 12.10), an icon of the bar:
// under a code, its minutes left beside it, counted once a minute while it
// lasts, nothing after; without code, the icon alone. A click opens the page
// Réglages.
function AdminIndicator({until}: {until: number}) {
  const [now, setNow] = useState(Date.now());
  useEffect(() => {
    if (!until || until <= now) return;
    const timer = setTimeout(() => setNow(Date.now()), Math.min(60_000, until - now));
    return () => clearTimeout(timer);
  }, [until, now]);
  if (until && until <= now) return null;
  const minutes = until ? adminMinutes(until, now) : 0;
  return <Indicator label={until ? `Mode administrateur ouvert · encore ${minutes} min` : 'Mode administrateur ouvert'} target="admin" className="px-1 has-[>svg]:px-1">
    <UserCog className="size-4"/>{until > 0 && <span className="tabular-nums">{minutes} min</span>}
  </Indicator>;
}

// The devices waiting for a choice.
function labels(indicators: BarIndicators) {
  const small = smallIcon;
  return [
    indicators.usb === 'pending' && <Label key="usb" label="USB · un périphérique attend votre choix" target="usb" icon={<Usb className={small}/>}>{waitingLabel('usb', indicators.waiting)}</Label>,
    indicators.bluetooth === 'pending' && <Label key="bluetooth" label="Bluetooth · un périphérique attend votre choix" target="usb" icon={<Bluetooth className={small}/>}>{waitingLabel('bluetooth', indicators.waiting)}</Label>,
    indicators.camera === 'pending' && <Label key="camera" label="Caméra · en attente" target="camera" icon={<Camera className={small}/>}>Caméra en attente</Label>,
  ].filter(item => !!item);
}

// A network asking for a sign-in, and the updates whose deadline nears: they
// wait for the person too, after the devices.
function signInLabel(kind: 'cable' | 'wifi') {
  return <Label key="portal" label="Se connecter au réseau" target={kind} icon={kind === 'cable' ? <EthernetPort className={smallIcon}/> : <Wifi className={smallIcon}/>}>Se connecter au réseau</Label>;
}
const reminderLabel = <Label key="updates" label="Mises à jour bientôt" target="updates" icon={<PackageCheck className={smallIcon}/>}>Mises à jour bientôt</Label>;
// The restart an update ready asks for, the last day then past its delay.
const restartLabel = (needed: boolean) => needed
  ? <Label key="restart" label="Redémarrage nécessaire · une mise à jour attend" target="updates" icon={<RotateCcw className={smallIcon}/>}>Redémarrage nécessaire</Label>
  : <Label key="restart" label="Redémarrer bientôt · une mise à jour est prête" target="updates" icon={<RotateCcw className={smallIcon}/>}>Redémarrer bientôt</Label>;

// The shared list of what waits, from the state of the full interface, as
// the bar draws it (statusItems), its reminder as osixia-atoll-ui
// (App.updateNotice).
function waitingItems(state: State) {
  const cable = !!state.ethernet?.some(e => e.connected);
  const signIn = state.portal?.detected && (cable || state.networks?.some(n => n.active)) || state.barIndicators?.network === 'action-required';
  const updates = state.isletUpdates;
  const reminder = !!updates?.reminder && (updates.updates.length > 0 || (!!state.systemUpdate?.version && !state.systemUpdate.ready));
  return [...(state.barIndicators ? labels(state.barIndicators) : []), signIn && signInLabel(cable ? 'cable' : 'wifi'), state.systemUpdate?.restartSoon ? restartLabel(!!state.systemUpdate.restartNeeded) : reminder && reminderLabel].filter(item => !!item);
}

// What waits for the person, several at once: one line each, which opens its
// compact view.
export function MiniAttention({state}: {state: State}) {
  const items = waitingItems(state);
  return <main className="flex h-dvh flex-col gap-3 p-4" aria-label="En attente de votre choix">
    <h1 className="font-semibold">En attente de votre choix</h1>
    <ScrollArea className="min-h-0 flex-1">
      <ItemGroup className="gap-2 pr-3">
        {items.map(item => <Item key={item.key} asChild variant="outline" size="sm" className="border-primary">
          <button type="button" className="w-full text-left hover:bg-accent" onClick={() => void api().OpenMini(item.props.target).catch(() => {})}>
            <span className="size-1.5 shrink-0 rounded-full bg-primary"/>
            <ItemMedia className="[&_svg]:size-4">{item.props.icon}</ItemMedia><ItemContent><ItemTitle>{item.props.children}</ItemTitle></ItemContent><ChevronDown className="size-4 -rotate-90 text-muted-foreground"/>
          </button>
        </Item>)}
        {!items.length && <p className="py-3 text-sm text-muted-foreground" role="status">Tout est réglé.</p>}
      </ItemGroup>
    </ScrollArea>
  </main>;
}

// The access of the host to the network, in the capsule: the wired network
// first, else the Wi-Fi with its signal; dimmed without connection or while
// a page asks to sign in.
function linkGlyph(link: BarLink): {icon: ReactNode; words: string} {
  const dim = link.portal ? 'opacity-50' : '';
  if (link.kind === 'ethernet') return {icon: <EthernetPort className={cn('size-4', dim)}/>, words: `filaire · ${link.name}`};
  if (link.kind === 'wifi') {
    // The levels of the Wi-Fi list, from 0 to 3 (settings.SignalBars).
    const Icon = link.bars >= 3 ? Wifi : link.bars === 2 ? WifiHigh : link.bars === 1 ? WifiLow : WifiZero;
    return {icon: <Icon className={cn('size-4', dim)}/>, words: `Wi-Fi · ${link.name}`};
  }
  return {icon: <WifiOff className="size-4 opacity-50"/>, words: 'aucune connexion'};
}

// The power, in the capsule: the battery and, if chosen, its percentage;
// mains alone otherwise.
function powerGlyph(power: BarState['power'], showPercentage: boolean): {icon: ReactNode; words: string} {
  const {source, battery, activeProfile} = power;
  const profile = profileWords(activeProfile);
  // The profile, when away from the usual one, marked on the icon.
  const marked = (icon: ReactNode) => <span className="relative flex">{icon}<ProfileMark id={activeProfile}/></span>;
  if (source === 'mains') return {icon: marked(<Zap className="size-4"/>), words: `sur secteur${profile}`};
  if (!source || !battery || !battery.measured) return {icon: marked(<BatteryIcon className="size-4 opacity-50"/>), words: `charge inconnue${profile}`};
  let words = `${sourceTitles[source]} · ${battery.percentage} %`;
  if (battery.minutes > 0 && battery.charging) words += ` · pleine dans ${duration(battery.minutes)}`;
  else if (battery.minutes > 0 && !battery.onMains) words += ` · ${duration(battery.minutes)} restantes`;
  if (battery.charging) words += ' · en charge';
  else if (battery.onMains) words += ' · sur secteur';
  else if (battery.low) words += ' · faible';
  const Icon = batteryIcon(battery);
  // Low on battery, in red: plug it in (ARCHITECTURE.md 10.3).
  const low = battery.low && !battery.onMains;
  return {icon: <span className={cn('flex items-center gap-1', low && 'text-destructive')}>{marked(<Icon className="size-4" aria-hidden="true"/>)}{showPercentage && <span className="tabular-nums">{battery.percentage} %</span>}</span>, words: words + profile};
}

// The status capsule: one target, its glyphs a glance at the state, the
// private networks of the environment, the network of the computer and its
// power; it opens the Control centre, with what is touched less often.
function Capsule({indicators, state}: {indicators: BarIndicators; state: BarState}) {
  const link = indicators.network === 'error'
    ? {icon: <Globe className="size-4 text-destructive"/>, words: 'Internet indisponible'}
    : linkGlyph(state.link ?? {kind: 'none', bars: 0, name: '', portal: false});
  const power = powerGlyph(state.power, state.batteryPercentage);
  const shield = indicators.private && indicators.private !== 'off' ? indicators.private : undefined;
  // The microphone and the sound of the computer, as the environment may use
  // them: crossed out while cut, the sound by its volume. One that an islet
  // uses shows on every bar, with its dot, even where it is turned off.
  const micUsers = indicators.microphoneUsedBy, soundUsers = indicators.speakersUsedBy, cameraUsers = indicators.cameraUsedBy;
  const mic = indicators.noMicrophone && !micUsers?.length ? undefined : !state.microphone.available ? {Icon: MicOff, words: 'micro indisponible', dim: true}
    : {Icon: state.microphone.muted ? MicOff : Mic, words: state.microphone.muted ? 'micro coupé' : `micro ${state.microphone.volume} %`, dim: false, users: micUsers};
  const sound = indicators.noSpeakers && !soundUsers?.length ? undefined : !state.audio.available ? {Icon: VolumeX, words: 'son indisponible', dim: true}
    : {Icon: volumeIcon(state.audio.volume, state.audio.muted), words: state.audio.muted ? 'son coupé' : `son ${state.audio.volume} %`, dim: false, users: soundUsers};
  // The camera, while the environment may use it, dimmed when it is plugged
  // elsewhere; one waiting for a choice is a label of the bar. One that an
  // islet uses shows on every bar.
  const level = indicators.camera;
  const camera = !level || level === 'none' || level === 'pending'
    ? cameraUsers?.length ? {Icon: Camera, words: 'caméra', dim: false, users: cameraUsers} : undefined
    : {Icon: level === 'ready' ? Camera : CameraOff, words: level === 'ready' ? 'caméra accessible ici' : level === 'unknown' ? 'caméra, état inconnu' : 'caméra non accessible ici', dim: level !== 'ready' && !cameraUsers?.length, users: cameraUsers};
  // What the environment may not use of the computer leaves its bar, as the
  // sound and the microphone: its network, its Bluetooth.
  const showLink = !indicators.noNetwork;
  const showBluetooth = state.bluetooth && !indicators.noBluetooth;
  const label = ['Centre de contrôle', state.airplane && 'mode avion', shield && privateTitles[shield], showLink && `Réseau · ${link.words}`, showBluetooth && 'Bluetooth activé', camera && usedBy(camera.words, camera.users, 'utilisée'), mic && usedBy(mic.words, mic.users, 'utilisé'), sound && usedBy(sound.words, sound.users, 'utilisé'), power.words].filter(Boolean).join(' · ');
  const divider = <Separator orientation="vertical" className="bg-foreground/25 data-[orientation=vertical]:h-3"/>;
  const media = !!(camera || mic || sound);
  // A line only between two groups that show something: an islet without
  // network nor Bluetooth may have none of the first.
  const linkShown = showLink && !(state.airplane && state.link?.kind !== 'ethernet' && state.link?.kind !== 'wifi');
  const network = !!shield || state.airplane || linkShown || showBluetooth;
  // By kind, a thin line between: the network; the camera, the microphone
  // and the speakers; the power, with its icon last, where novices look for
  // turning off: the Control centre it opens has « Éteindre ou verrouiller ».
  return <Indicator label={`${label} · éteindre ou verrouiller`} target="control" className={cn(shapeHeight, 'gap-2 rounded-full px-2 has-[>svg]:px-2', toRightEdge)}>
    {shield && <TunnelShield state={shield} className="size-3.5"/>}
    {/* In airplane mode, its plane, in place of the Wi-Fi it turned off, or
        beside the cable; a radio turned on by hand ends it. */}
    {state.airplane && <Plane className="size-4"/>}
    {linkShown && link.icon}
    {/* The Bluetooth of the computer while it is on, beside its network,
        on the bars of the islets that may receive Bluetooth devices. */}
    {showBluetooth && <Bluetooth className="size-4"/>}
    {network && media && divider}
    {camera && <InUse used={!!camera.users?.length}><camera.Icon className={cn('size-4', camera.dim && 'opacity-50')}/></InUse>}
    {mic && <InUse used={!!mic.users?.length}><mic.Icon className={cn('size-4', mic.dim && 'opacity-50')}/></InUse>}
    {sound && <InUse used={!!sound.users?.length}><sound.Icon className={cn('size-4', sound.dim && 'opacity-50')}/></InUse>}
    {(network || media) && divider}
    {power.icon}
    <Power className="size-4"/>
  </Indicator>;
}

// The words of a camera, a microphone or speakers, with the islets that use
// them now: « micro 40 %, utilisé par Debian et Windows ».
function usedBy(words: string, users: string[] | undefined, used: string) {
  if (!users?.length) return words;
  const names = users.length === 1 ? users[0] : `${users.slice(0, -1).join(', ')} et ${users[users.length - 1]}`;
  return `${words}, ${used} par ${names}`;
}

// The dot of a camera, a microphone or speakers that an islet uses now
// (ARCHITECTURE.md 10.7), as phones show it: the violet of Atoll whatever the
// accent of the organization, the computer saying it, not the brand.
function InUse({used, children}: {used?: boolean; children: ReactNode}) {
  if (!used) return children;
  return <span className="relative flex">{children}<span aria-hidden="true" className="absolute -top-0.5 -right-0.5 size-1.5 rounded-full bg-violet-600 ring-2 ring-background"/></span>;
}

// What the right of a bar shows (ARCHITECTURE.md 10.7): what waits for the
// person, in one label; the sends of files and the copied text; the states,
// icons that open their page; last the status capsule, with the camera, the
// microphone and the sound, which the Control centre sets. Turning off or
// locking is in the Control centre, and the power key asks it.
function statusItems(indicators: BarIndicators, state: BarState): ReactNode[] {
  const link = state.link ?? {kind: 'none', bars: 0, name: '', portal: false};
  const waiting = [
    ...labels(indicators),
    (link.portal || indicators.network === 'action-required') && signInLabel(link.kind === 'ethernet' ? 'cable' : 'wifi'),
    state.updateNotice === 'reminder' && reminderLabel,
    (state.updateNotice === 'restart' || state.updateNotice === 'restart-needed') && restartLabel(state.updateNotice === 'restart-needed'),
  ].filter(item => !!item);
  // Several at once, one label, which opens their list (MiniAttention).
  const badges = waiting.length > 1
    ? [<Label key="attention" label={`${waiting.length} choses en attente`} target="attention" trailing={<ChevronDown className={chevron}/>}>{waiting.length} choses en attente</Label>]
    : waiting;
  const states = [
    // The Bluetooth keyboard or mouse cut at the opening: said only, then,
    // when it is long, a click opens what to do (ARCHITECTURE.md 11.6.4).
    state.returning && (state.returning.late
      ? <Indicator key="returning" label={`${returningWords(state.returning)} · voir quoi faire`} target="bluetooth"><Bluetooth className="size-4"/><span className="whitespace-nowrap">{returningWords(state.returning)}</span></Indicator>
      : <span key="returning" role="status" className={cn(barText, 'flex items-center gap-1 px-1.5 whitespace-nowrap')}><Bluetooth className="size-4"/>{returningWords(state.returning)}</span>),
    // A grave problem, whatever it is, in one word: À propos, which it
    // opens, says what it is and what to do (ARCHITECTURE.md 10.7).
    state.anomaly && <Indicator key="anomaly" label="Anomalie · voir quoi faire" target="about"><TriangleAlert className="size-4 text-destructive"/><span className="whitespace-nowrap">Anomalie</span></Indicator>,
    // A reduced protection next: a risk, before a mode the person opened.
    state.reducedProtection && <Indicator key="protection" label="Protection réduite · voir pourquoi" target="protection" className="px-1 has-[>svg]:px-1"><TriangleAlert className="size-4 text-amber-600 dark:text-amber-400"/></Indicator>,
    (!!state.adminUntil || state.adminShown) && <AdminIndicator key="admin" until={state.adminUntil ?? 0}/>,
    state.updateNotice === 'available' && <Indicator key="updates" label="Mises à jour disponibles" target="updates" className="px-1 has-[>svg]:px-1"><PackageCheck className="size-4"/></Indicator>,
    state.updateNotice === 'ready' && <Indicator key="updates" label="Mise à jour prête · redémarrez pour l’installer" target="updates" className="px-1 has-[>svg]:px-1"><RotateCcw className="size-4"/></Indicator>,
  ].filter(Boolean);
  const actions = [
    // Each send of files has its own icon, alongside copied text, in every
    // phase, and opens its own view; its label names the islet it leaves.
    ...(indicators.files ?? []).map(send => {
      const from = Object.values(state.shown ?? {}).find(e => e.id === send.source)?.name;
      if (send.state === 'pending') {
        return <Label key={`files-${send.source}`} target="files" source={send.source} label={from ? `Fichiers à envoyer · depuis ${from}` : 'Fichiers à envoyer'} icon={<FileUp className="size-4"/>}>Fichiers à envoyer</Label>;
      }
      const label = send.state === 'sending' ? 'Envoi de fichiers en cours' : 'Envoi de fichiers terminé';
      return <Indicator key={`files-${send.source}`} label={from ? `${label} · depuis ${from}` : label} target="files" source={send.source} className="px-1 has-[>svg]:px-1">
        {send.state === 'sending' ? <Spinner className="size-4"/> : <FileUp className="size-4"/>}
      </Indicator>;
    }),
    // The copied text, sent just after a copy: one click, as before.
    indicators.clipboard && <Indicator key="clipboard" label={indicators.clipboardActivity === 'copy' ? 'Envoi de texte en cours' : indicators.clipboardActivity === 'paste' ? 'Réception de texte en cours' : 'Copier-coller'} target="clipboard" className="px-1 has-[>svg]:px-1">
      {indicators.clipboardActivity === 'copy' ? <ClipboardPaste className="size-4"/> : indicators.clipboardActivity === 'paste' ? <ClipboardCopy className="size-4"/> : <Clipboard className="size-4"/>}
    </Indicator>,
  ].filter(Boolean);
  // Between groups, what shows (the label, a glyph) stands 20 px apart, as
  // the clipboard from the first glyph of the capsule (8 px of gap, its 8 px
  // padding, 4 px of the action button): the label gets 4 px more, the
  // action buttons and the states 4 px more on their left.
  return [
    ...(badges.length ? [<div key="badges" className="mr-1 flex shrink-0 items-center">{badges}</div>] : []),
    ...(actions.length ? [<div key="actions" className="ml-1 flex shrink-0 items-center">{actions}</div>] : []),
    ...(states.length ? [<div key="states" className="ml-1 flex shrink-0 items-center">{states}</div>] : []),
    <Capsule key="capsule" indicators={indicators} state={state}/>,
  ];
}

// The room in the middle of the bar, kept centred: twice the distance from
// the centre to the nearer side, a gap left on each. Measured again only
// when the bar or one side changes size (a badge comes or goes), never on
// a timer; observed again only when the middle or the right side comes or
// goes.
const middleGap = 8;
function useMiddleRoom(shown: boolean, sided: boolean) {
  const bar = useRef<HTMLDivElement>(null);
  const left = useRef<HTMLSpanElement>(null);
  const middle = useRef<HTMLSpanElement>(null);
  const right = useRef<HTMLDivElement>(null);
  useLayoutEffect(() => {
    const measure = () => {
      if (!bar.current || !middle.current) return;
      const box = bar.current.getBoundingClientRect();
      const style = getComputedStyle(bar.current);
      const centre = box.left + box.width / 2;
      const from = left.current ? left.current.getBoundingClientRect().right : box.left + parseFloat(style.paddingLeft);
      const to = right.current ? right.current.getBoundingClientRect().left : box.right - parseFloat(style.paddingRight);
      middle.current.style.maxWidth = `${Math.max(0, 2 * Math.min(centre - from, to - centre) - 2 * middleGap)}px`;
    };
    const observer = new ResizeObserver(measure);
    for (const element of [bar.current, left.current, right.current]) if (element) observer.observe(element);
    measure();
    return () => observer.disconnect();
  }, [shown, sided]);
  return {bar, left, middle, right};
}

// The Osixia Atoll bar of a screen (ARCHITECTURE.md 10.7). The primary screen of each
// environment shown carries the status of that environment on its right
// (statusItems): labels while something happens, the camera, the
// microphone, the speakers and the status capsule of the Control centre.
// The other screens show their environment only.
// Every bar has in its middle the organisation that manages the station, if
// any, then Osixia Atoll, which open the full interface on the screen.
// A click opens the view of an indicator under the bar, and a click on the
// name of the environment the choice of the environment of the screen. Its
// bottom edge is in the colour of the environment, which a VM cannot draw
// over.
export function OsixiaAtollBar({output, snapshot}: {output: string; snapshot: BarSnapshot}) {
  const {connected, state} = snapshot;
  const indicators = connected ? state.indicators?.[output] : undefined;
  const environment = connected ? state.shown?.[output] : undefined;
  const {bar, left, middle, right} = useMiddleRoom(connected, !!indicators);
  return <OpenTarget.Provider value={connected && state.openOutput === output ? {target: state.openTarget, source: state.openSource} : {}}><div ref={bar} className={cn("@container relative flex h-dvh items-center gap-1 overflow-hidden border-b-4 bg-background px-1 text-foreground select-none", barText)}
    style={environment?.color ? {borderBottomColor: environment.color} : undefined}>
    <span ref={left} className="relative flex shrink-0 items-center">{connected
      ? <Indicator label="Choisir ce qui s’affiche sur cet écran" target="environment" className={cn('h-auto rounded-full p-0 has-[>svg]:px-0', toLeftEdge)}><EnvironmentBadge environment={environment}/></Indicator>
      : <span className="text-muted-foreground">Osixia Atoll ne répond pas</span>}</span>
    {/* In the middle of the bar, always, and never over the islet nor the
        badges: as wide as the room the longer side leaves (useMiddleRoom),
        the name cut by « … » when it lacks. */}
    {connected && <span ref={middle} className="absolute left-1/2 flex -translate-x-1/2 justify-center">
      <Indicator label={[state.organization, 'Osixia Atoll', 'ouvrir l’application'].filter(Boolean).join(' · ')} target="home"
        className={cn('min-w-0 max-w-full shrink', !(state.organization || state.organizationLogo) && 'group/home h-auto rounded-full p-0 has-[>svg]:px-0 hover:bg-transparent aria-expanded:bg-transparent dark:hover:bg-transparent')}>
        {/* As the title of home: the organisation that manages the station
            comes first, its logo then its name, and Osixia Atoll after, more
            discreet. Without organisation, unlike home, the shield of Osixia
            Atoll and its name in one badge, the size of the one of the
            screen on the left, lightened while hovered or open as the other
            buttons of the bar: violet stays for what waits. The bar,
            drawn by the host, is the place no environment can imitate. On a
            narrow screen, only the first of them stays: the logo, or else
            the name. */}
        {state.organizationLogo && <img src={state.organizationLogo} alt="" className="size-4 shrink-0 object-contain"/>}
        {state.organization && <span className={cn('max-w-[30rem] min-w-0 truncate font-medium', state.organizationLogo && 'hidden @3xl:inline')}>{state.organization}</span>}
        {(state.organization || state.organizationLogo) ? <>
          <Separator orientation="vertical" className="mx-0.5 hidden data-[orientation=vertical]:h-3.5 @3xl:block"/>
          <span className="hidden shrink-0 text-muted-foreground @3xl:inline">Osixia Atoll</span>
        </> : <>
          <Badge variant="ghost" className={cn(badgeText, "px-1 text-foreground group-hover/home:bg-foreground/15 group-aria-expanded/home:bg-foreground/15 @3xl:pr-2 @3xl:pl-1.5")}><OsixiaAtollLogo key={state.osixiaAtoll ? 'hidden' : 'shown'} className="osixia-atoll-logo size-4 text-primary"/><span className="hidden @3xl:inline">Osixia Atoll</span></Badge>
        </>}
      </Indicator>
    </span>}
    {indicators && <div ref={right} className="relative ml-auto flex shrink-0 items-center gap-2">{statusItems(indicators, state)}</div>}
  </div></OpenTarget.Provider>;
}

