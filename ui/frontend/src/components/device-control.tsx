import { useEffect, useState, type ReactNode } from 'react';
import { Bluetooth, Camera, CircleHelp, Ellipsis, CreditCard, EthernetPort, HardDrive, Headphones, Keyboard, KeyRound, Laptop, Monitor, Mouse, PlugZap, Printer, Smartphone, type LucideIcon } from 'lucide-react';
import { refOf } from '@/lib/device-types';
import { api, asksKeyboard, hostOnly, isInput, isletName, pending, waitingNow, type Bluetooth as BluetoothRadio, type DeviceKind, type DeviceRules, type EnvironmentStatus, type Peripheral, type State } from '@/bridge';
import { useReserved } from '@/components/admin';
import { Spinner } from '@/components/ui/spinner';
import { cn } from '@/lib/utils';
import { accent } from '@/lib/colors';
import { IsletText } from '@/components/environment-label';
import { Button } from '@/components/ui/button';
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from '@/components/ui/dropdown-menu';
import { InputOTP, InputOTPGroup, InputOTPSlot } from '@/components/ui/input-otp';
import { Item, ItemActions, ItemContent, ItemDescription, ItemMedia, ItemTitle } from '@/components/ui/item';
import { Switch } from '@/components/ui/switch';
import { Checkbox } from '@/components/ui/checkbox';
import { Label } from '@/components/ui/label';
import { rulesOf } from '@/components/device-rules';
import { Hint } from '@/components/hint';
import { Announced } from '@/components/announced';
import { menuSurface, menuRows } from '@/lib/surface';

type Islet = Pick<EnvironmentStatus, 'id' | 'name' | 'color' | 'icon'>;
type Run = (action: () => Promise<void>, options?: {free?: boolean}) => Promise<void>;

// Parts shared by the USB and Bluetooth pages and the compact peripherals
// window. USB and Bluetooth devices follow the same rules (ARCHITECTURE.md
// 10.4).

const kindIcons: Record<DeviceKind, LucideIcon> = {
  storage: HardDrive, smartcard: CreditCard, printer: Printer, keyboard: Keyboard, mouse: Mouse,
  network: EthernetPort, audio: Headphones, camera: Camera, phone: Smartphone, computer: Laptop,
  adapter: Bluetooth, dock: Monitor, ups: PlugZap, other: KeyRound, unknown: CircleHelp,
};

// Why a device serves the host rather than one environment.
function hostRole(d: Peripheral): string {
  // A speaker, a headset or a microphone serves every islet allowed sound.
  if (isInput(d.kind) || d.kind === 'audio') return 'Fonctionne partout';
  if (d.kind === 'adapter') return 'Bluetooth de cet ordinateur';
  if (d.kind === 'ups') return 'Surveillé par cet ordinateur';
  return 'Partagé avec les îlots qui l’acceptent';
}

// Where a device is, and why when it cannot move; the islets name those it
// serves or served last.
export function deviceStatus(d: Peripheral, islets: Islet[] = []): string {
  if (d.lend) return lendStatus(d);
  // Pairing, a phone or a computer shows a code to compare, at once.
  if (d.pairingConfirm && d.pairingCode) return `Le périphérique affiche-t-il ${d.pairingCode} ?`;
  // Pairing, a keyboard asks the person to type a code on it, at once.
  if (d.pairingCode) return `Tapez ${d.pairingCode} sur le clavier, puis Entrée${d.pairingEntered ? ` · ${d.pairingEntered} chiffre${d.pairingEntered > 1 ? 's' : ''} tapé${d.pairingEntered > 1 ? 's' : ''}` : ''}`;
  if (asksKeyboard(d) || d.declined) return keyboardStatus;
  if (d.notOffered) return 'Non autorisé';
  if (d.refusal) return `${d.hardened ? 'Bloqué par les réglages de cet ordinateur' : 'Non disponible'} : ${d.refusal}`;
  if (!d.paired) return 'Non jumelé';
  if (!d.connected) return 'Déconnecté';
  if (hostOnly(d)) return hostRole(d);
  if (d.ignored && !d.attached) return 'Pas utilisé pour l’instant';
  if (d.attached) return `Dans ${isletName(islets, d.attached) || 'un îlot'}`;
  const last = d.last && isletName(islets, d.last);
  // Nothing to do here: an islet takes it from its bar, if one may.
  return (d.allowed.length ? 'Prêt, à choisir dans la barre d’un îlot' : 'Pas utilisé pour l’instant') + (last ? ` · utilisé en dernier dans ${last}` : '');
}

// A connected device is framed in the colour of the environment it is given
// to, as its bars, or in violet while it is on the host, as the Wi-Fi
// network joined: shared with all of them, or waiting for a choice, such as
// a security key. A refused device is not framed. The islets its status
// names have their icon (IsletText).
// mark follows its name, as the star of a saved device; below comes under
// it, across the item, as a question. A status null shows no line.
// rows: a row of a settings group, without frame, its icon in the colour of
// the islet it serves, or in violet on the computer, as the Wi-Fi network
// joined in the page Réseau.
export function DeviceItem({device: d, colors, islets = [], status, mark, below, children, plain = false, rows = false}: {device: Peripheral; colors: Record<string, string>; islets?: Islet[]; status?: ReactNode; mark?: ReactNode; below?: ReactNode; children?: ReactNode; plain?: boolean; rows?: boolean}) {
  const Icon = d.securityKey ? KeyRound : kindIcons[d.kind];
  // plain: a neutral outline, as for a device used in another islet.
  const serving = d.connected && !d.refusal && !plain;
  const color = serving && d.attached ? colors[d.attached] : undefined;
  return <Item variant="outline" size="sm" style={color && !rows ? {borderColor: color} : undefined}
    className={cn('group/device flex-wrap', serving && !color && !rows && 'border-primary')}>
    <ItemMedia className={cn('[&_svg]:size-4', (!d.connected || !!d.refusal) && 'text-muted-foreground', rows && serving && !color && 'text-primary')} style={rows && color ? {color} : undefined}><Icon/></ItemMedia>
    {/* Its name keeps room: the actions go below it rather than squeeze it. */}
    <ItemContent className="min-w-36">
      <ItemTitle>{d.name}{mark}</ItemTitle>
      <Announced name={d.announced} prominent={d.bus === 'bluetooth'}/>
      {status !== null && <ItemDescription className={cn(d.refusal && !d.declined && !d.notOffered && 'text-destructive')}>{status ?? <IsletText text={deviceStatus(d, islets)} islets={islets}/>}</ItemDescription>}
      {(asksKeyboard(d) || d.declined) && <KeyboardCode device={d}/>}
    </ItemContent>
    {children}
    {below}
  </Item>;
}

// Gives a device to an environment, which it goes back to the next times
// (ARCHITECTURE.md 10.4). Taking it from another environment asks for
// confirmation first, with a reminder to eject a storage device.
export function UseInButton({device, environment, islets = [], busy, run}: {
  device: Peripheral; environment: string; islets?: Islet[]; busy: boolean; run: Run;
}) {
  const [confirming, setConfirming] = useState(false);
  // The environment is the one of the view: the button says only what it does.
  const label = 'Utiliser';
  const destination = islets.find(e => e.id === environment);
  const destinationStyle = accent(destination?.color);
  const from = isletName(islets, device.attached) || 'l’autre îlot';
  const attach = () => void run(() => api().AttachDevice(device.id, environment));
  // Even taken from another islet, it starts something here: filled.
  if (!confirming) return <Button size="sm" style={destinationStyle} disabled={busy} aria-label={`Utiliser dans ${destination?.name ?? 'cet îlot'}`}
    onClick={() => device.attached && device.attached !== environment ? setConfirming(true) : attach()}>{label}</Button>;
  return <div className="grid w-full gap-2 text-sm">
    <p><IsletText islets={islets} text={`Retirer de ${from} pour l’utiliser dans ${destination?.name ?? 'cet îlot'} ?`
      + (device.kind === 'storage' ? ` Éjectez-le d’abord dans ${from} pour ne pas perdre de données.` : '')
      + (device.kind === 'camera' ? ' Un appel vidéo en cours peut perdre son image et le micro intégré à la caméra.' : '')}/></p>
    <div className="flex gap-2">
      <Button size="sm" style={destinationStyle} disabled={busy} onClick={() => { setConfirming(false); attach(); }}>Confirmer</Button>
      <Button size="sm" variant="ghost" onClick={() => setConfirming(false)}>Annuler</Button>
    </div>
  </div>;
}

// Puts a device back on the host, which forgets its environment, with the
// same reminder for storage.
export function DetachButton({device, islets = [], busy, run}: {device: Peripheral; islets?: Islet[]; busy: boolean; run: Run}) {
  const [confirming, setConfirming] = useState(false);
  const detach = () => void run(() => api().DetachDevice(device.id));
  if (device.kind !== 'storage') return <Button size="sm" variant="outline" disabled={busy} onClick={detach}>Retirer</Button>;
  if (!confirming) return <Button size="sm" variant="outline" disabled={busy} onClick={() => setConfirming(true)}>Retirer</Button>;
  return <div className="grid w-full gap-2 text-sm">
    <p>Éjectez d’abord le support dans {isletName(islets, device.attached) || 'l’îlot'} pour ne pas perdre de données.</p>
    <div className="flex gap-2">
      <Button size="sm" disabled={busy} onClick={() => { setConfirming(false); detach(); }}>Confirmer</Button>
      <Button size="sm" variant="ghost" onClick={() => setConfirming(false)}>Annuler</Button>
    </div>
  </div>;
}

// UseHereButton takes a key from its islet for the screen that needs it, a
// file to read or the code of a security key; onUsed tells it, for the
// screen to give it back when done (ARCHITECTURE.md 11.6.1). A storage key
// is ejected in the islet first, as when it is taken out.
export function UseHereButton({device, islets = [], busy, run, onUsed}: {device: Peripheral; islets?: Islet[]; busy: boolean; run: Run; onUsed(id: string): void}) {
  const [confirming, setConfirming] = useState(false);
  const use = () => void run(async () => { await api().UseDeviceHere(device.id); onUsed(device.id); });
  if (device.kind !== 'storage') return <Button size="sm" disabled={busy} onClick={use}>L’utiliser ici</Button>;
  if (!confirming) return <Button size="sm" disabled={busy} onClick={() => setConfirming(true)}>L’utiliser ici</Button>;
  return <div className="grid w-full gap-2 text-sm">
    <p>Éjectez d’abord le support dans {isletName(islets, device.attached) || 'l’îlot'} pour ne pas perdre de données. Il lui sera rendu ensuite.</p>
    <div className="flex gap-2">
      <Button size="sm" disabled={busy} onClick={() => { setConfirming(false); use(); }}>Confirmer</Button>
      <Button size="sm" variant="ghost" onClick={() => setConfirming(false)}>Annuler</Button>
    </div>
  </div>;
}

// useBorrowed keeps the devices taken from their islets by a screen: keep
// notes one, giveBack gives them all back, as when the screen goes.
export function useBorrowed(): {keep(id: string): void; giveBack(): void} {
  const [borrowed] = useState(() => {
    const ids = new Set<string>();
    return {
      keep: (id: string) => { ids.add(id); },
      giveBack: () => { for (const id of ids) void api().GiveDeviceBack(id); ids.clear(); },
    };
  });
  useEffect(() => borrowed.giveBack, [borrowed]);
  return borrowed;
}

// What a keyboard to accept says, new or stopped alike.
const keyboardStatus = 'Il n’écrit rien tant que vous ne l’acceptez pas';

// The code of a keyboard to accept, discreet: a click is enough with a
// mouse, the code serves without one, and nothing can tell a mouse that is
// there from a ghost that is not. The digits typed show once the first one
// is: the agent reads them, the keys of that keyboard never reach the
// interface, so the boxes only show, and take no input.
function KeyboardCode({device: d}: {device: Peripheral}) {
  const code = d.code ? `${d.code.slice(0, 3)} ${d.code.slice(3)}` : '';
  return <div className="grid gap-1 text-xs text-muted-foreground">
    {code
      ? <p>Sans souris : tapez sur lui <strong className="font-semibold whitespace-nowrap text-foreground">{code}</strong></p>
      : <p>Trop de codes erronés : utilisez-le d’ici, ou rebranchez-le.</p>}
    {!!d.typed && <InputOTP maxLength={6} value={d.typed} readOnly tabIndex={-1} aria-label="Chiffres tapés sur ce clavier" containerClassName="pointer-events-none gap-1">
      {[[0, 1, 2], [3, 4, 5]].map(group => <InputOTPGroup key={group[0]}>
        {group.map(i => <InputOTPSlot key={i} index={i} className="h-7 w-6 font-mono"/>)}
      </InputOTPGroup>)}
    </InputOTP>}
    {!!d.failures && !d.typed && code && <p role="status" className="text-destructive">Code erroné : tapez le nouveau code.</p>}
  </div>;
}

// Answers for a keyboard plugged in during the session: its code typed on
// it, which a keyboard that types by itself cannot see, or a click given
// with a device already accepted (ARCHITECTURE.md 11.6.1). Refused, it can
// still be accepted after all.
export function KeyboardAnswer({device, busy, run}: {device: Peripheral; busy: boolean; run: Run}) {
  return <div className="flex flex-wrap justify-end gap-2">
    <Button size="sm" disabled={busy} aria-label={`Utiliser ${device.label}`} onClick={() => void run(() => api().AcceptKeyboard(device.id))}>Utiliser</Button>
    {!device.declined && <Button size="sm" variant="ghost" disabled={busy} onClick={() => void run(() => api().RefuseKeyboard(device.id))}>Refuser</Button>}
  </div>;
}

// Leaves a waiting device on the computer, without question, until it is
// plugged in or connected again; it can still go to an islet from there.
export function IgnoreButton({device, busy, run}: {device: Peripheral; busy: boolean; run: Run}) {
  return <Button size="sm" variant="ghost" disabled={busy} onClick={() => void run(() => api().IgnoreDevice(device.id))}>Ignorer</Button>;
}

// Whether a keyboard of the USB system VM is accepted: it can be stopped.
export const stoppable = (d: Peripheral) => !!d.usbVM && d.kind === 'keyboard' && d.connected && !d.waiting && !d.declined && !d.refusal;

// Stops an accepted keyboard, which types by itself or is no longer
// wanted; it is accepted again by its code, typed on it.
export function StopKeyboardButton({device, busy, run}: {device: Peripheral; busy: boolean; run: Run}) {
  const [confirming, setConfirming] = useState(false);
  if (!confirming) return <Button size="sm" variant="outline" disabled={busy} onClick={() => setConfirming(true)}>Ne plus utiliser</Button>;
  return <div className="grid w-full gap-2 text-sm">
    <p>Il n’écrira plus rien. Pour le réutiliser, vous taperez sur lui un code affiché ici.</p>
    <div className="flex gap-2">
      <Button size="sm" variant="outline" disabled={busy} onClick={() => { setConfirming(false); void run(() => api().RefuseKeyboard(device.id)); }}>Confirmer</Button>
      <Button size="sm" variant="ghost" onClick={() => setConfirming(false)}>Annuler</Button>
    </div>
  </div>;
}

export function ConnectButton({device, busy, run}: {device: Peripheral; busy: boolean; run: Run}) {
  return <Button size="sm" variant={device.connected ? 'outline' : 'default'} disabled={busy}
    onClick={() => void run(() => api().SetBluetoothConnected(device.id, !device.connected))}>{device.connected ? 'Déconnecter' : 'Connecter'}</Button>;
}

// Its place kept while it does not show: the rows do not move.
export const revealed = 'opacity-0 transition-opacity group-hover/device:opacity-100 group-focus-within/device:opacity-100 group-has-[[aria-expanded=true]]/device:opacity-100 focus-visible:opacity-100 [@media(hover:none)]:opacity-100';

// The forgetting of a paired device, seldom: in a menu shown under the
// pointer, as for a saved Wi-Fi network, rather than a second button.
export function ForgetMenu({name, busy, forget}: {name: string; busy: boolean; forget(): void}) {
  return <DropdownMenu modal={false}>
    <DropdownMenuTrigger asChild>
      <Button variant="ghost" size="icon-sm" aria-label={`Autres actions pour ${name}`} disabled={busy} className={cn(revealed, 'data-[state=open]:opacity-100')}><Ellipsis/></Button>
    </DropdownMenuTrigger>
    <DropdownMenuContent align="end" className={cn(menuSurface, menuRows)}><DropdownMenuItem onSelect={forget}>Oublier ce périphérique</DropdownMenuItem></DropdownMenuContent>
  </DropdownMenu>;
}

// The pairing of a device around; reveal: shown only under the pointer or
// the keyboard, as joining a Wi-Fi network. Only the button pairs: a click
// elsewhere on the row, by mistake, must not pair an unknown device.
export function PairButton({device, busy, run, reveal = false}: {device: Peripheral; busy: boolean; run: Run; reveal?: boolean}) {
  if (device.pairingConfirm) return <CompareCode device={device} run={run}/>;
  return <Button size="sm" className={cn(reveal && revealed)} disabled={busy} onClick={() => void run(() => api().PairBluetooth(device.id))}>Jumeler</Button>;
}


// While a phone or a computer pairs, it shows a code the person compares
// with the one shown here (deviceStatus): the answer goes while the pairing
// still keeps the interface busy, waiting for it.
function CompareCode({device, run}: {device: Peripheral; run: Run}) {
  const [answered, setAnswered] = useState(false);
  const answer = (same: boolean) => { setAnswered(true); void run(() => api().ConfirmBluetooth(device.id, same), {free: true}); };
  return <div className="flex flex-wrap justify-end gap-2">
    <Button size="sm" disabled={answered} onClick={() => answer(true)}>Oui</Button>
    <Button size="sm" variant="ghost" disabled={answered} onClick={() => answer(false)}>Non</Button>
  </div>;
}
// A search on the host lasts 30 s (hostsettings): like the Wi-Fi networks,
// search again while the devices are shown. Closing a window only hides it,
// so a hidden page does not search.
const searchPeriod = 30_000;
export function useBluetoothSearch(bluetooth: BluetoothRadio) {
  const searching = bluetooth.present && bluetooth.enabled;
  useEffect(() => {
    if (!searching) return;
    const scan = () => { if (!document.hidden) void api().ScanBluetooth().catch(() => {}); };
    scan();
    const timer = setInterval(scan, searchPeriod);
    document.addEventListener('visibilitychange', scan);
    return () => { clearInterval(timer); document.removeEventListener('visibilitychange', scan); };
  }, [searching]);
}

// Whether the Bluetooth searches the devices around: the arrows of its
// button turn (RefreshButton), as for the Wi-Fi networks.
export const bluetoothSearching = (bluetooth: BluetoothRadio) => bluetooth.present && bluetooth.enabled && bluetooth.discovering;

// Whether the islets are offered a device, the one choice of the full pages:
// where it goes is chosen in the bar of an islet, when it is open. Turned
// off, the device is in the black list of the station, never offered and
// never waiting, and leaves its islet: after a confirmation that reminds to
// eject a storage device. Without serial number, the black list names the
// model: the switch then holds for every device of it.
export const offerable = (d: Peripheral) => !!d.identity && !isInput(d.kind) && d.kind !== 'adapter' && d.kind !== 'ups'
  && (!!d.notOffered || !d.refusal && d.allowed.length > 0);
// locked: the black list is the policy's, greyed.
export function OfferSwitch({device: d, islets = [], rules, locked = false, busy, run}: {device: Peripheral; islets?: Islet[]; rules?: DeviceRules; locked?: boolean; busy: boolean; run: Run}) {
  const [confirming, setConfirming] = useState(false);
  const current = rulesOf(rules);
  const offered = !d.notOffered;
  const set = (next: boolean) => void run(() => api().SetStationRules({...current, deny: next
    ? current.deny.filter(r => !(r.bus === d.bus && (r.identity === d.identity || r.identity.endsWith(':') && d.identity.startsWith(r.identity))))
    : [...current.deny, refOf(d)]}));
  const change = (next: boolean) => !next && d.attached && (d.kind === 'storage' || d.kind === 'camera') ? setConfirming(true) : set(next);
  // Said beside it: alone at the end of a row, a switch tells nothing.
  const toggle = <span className="flex items-center gap-2 text-xs text-muted-foreground">
    <span aria-hidden="true">Dans les îlots</span>
    <Switch aria-label={`Autoriser ${d.label} dans les îlots`} checked={offered} disabled={busy || confirming || locked} onCheckedChange={change}/>
  </span>;
  return <>
    {d.identity.endsWith(':') ? <Hint label="Vaut pour tous les périphériques de ce modèle : celui-ci n’a pas de numéro de série.">{toggle}</Hint> : toggle}
    {confirming && <div className="grid w-full gap-2 text-sm">
      <p>{`Retirer de ${isletName(islets, d.attached) || 'son îlot'} ?`}{d.kind === 'storage' ? ` Éjectez-le d’abord dans ${isletName(islets, d.attached) || 'l’îlot'} pour ne pas perdre de données.`
        : ' Un appel vidéo en cours peut perdre son image et le micro intégré à la caméra.'}</p>
      <div className="flex gap-2">
        <Button size="sm" variant="outline" disabled={busy} onClick={() => { setConfirming(false); set(false); }}>Confirmer</Button>
        <Button size="sm" variant="ghost" onClick={() => setConfirming(false)}>Annuler</Button>
      </div>
    </div>}
  </>;
}

// Every action on a device, for the full pages: pairing and connection over
// Bluetooth, the answer of a keyboard, and whether the islets are offered it.
// These pages say where a device is in words, not in the colour of its
// islet: every connected device has the violet frame (colors unused).
export function FullDeviceItem({device: d, environments, rules, state, busy, run}: {device: Peripheral; colors?: Record<string, string>; environments: EnvironmentStatus[]; rules?: DeviceRules; state?: State; busy: boolean; run: Run}) {
  const bluetooth = d.bus === 'bluetooth';
  // Waiting while no islet that may receive it is open: nothing to do yet.
  // Around and not paired: its button revealed under the pointer.
  const pairable = bluetooth && !d.paired && !d.refusal && !busy;
  return <DeviceItem rows device={d} colors={{}} islets={environments} status={pending(d) && !waitingNow(d, environments) ? 'Pas utilisé pour l’instant' : undefined}>
    {(!d.refusal || d.declined || d.notOffered) && <ItemActions className="flex-wrap justify-end">
      {bluetooth && !d.paired && <PairButton device={d} busy={busy} run={run} reveal={pairable}/>}
      {(asksKeyboard(d) || d.declined) && <KeyboardAnswer device={d} busy={busy} run={run}/>}
      {d.lend && state && <LendActions device={d} state={state} busy={busy} run={run}/>}
      {stoppable(d) && <StopKeyboardButton device={d} busy={busy} run={run}/>}
      {offerable(d) && <OfferSwitch device={d} islets={environments} rules={rules} locked={!!state?.devicePolicy?.denied} busy={busy} run={run}/>}
      {bluetooth && d.paired && <>
        <ConnectButton device={d} busy={busy} run={run}/>
        <ForgetMenu name={d.label} busy={busy} forget={() => void run(() => api().ForgetBluetooth(d.id))}/>
      </>}
    </ItemActions>}
  </DeviceItem>;
}

// The lending of a device only the computer can drive, such as a DisplayLink
// dock (ARCHITECTURE.md 11.6.1): used, the computer manages it itself, with
// the basic protection. osixia-atoll-agent decides, by the policy.
function lendStatus(d: Peripheral): string {
  switch (d.lend) {
    case 'waiting': return 'Ses écrans ne s’affichent qu’avec la protection de base';
    case 'preparing': return 'Préparation…';
    case 'lent': return d.lendRemembered ? 'Fonctionne · protection de base · utilisée sans question à chaque branchement' : 'Fonctionne · protection de base';
    case 'failed': return 'La préparation n’a pas abouti';
    case 'refused': return `Non disponible : ${d.lendReason || 'désactivé'}`;
  }
  return 'Pas utilisée pour l’instant';
}

// Whether a device is lent to the computer, or being lent: an exception to
// the protection of the devices, shown apart (page Protection).
export const lending = (d: Peripheral) => d.lend === 'lent' || d.lend === 'preparing';

// Its actions: « Utiliser » asks first what changes, then the code of the
// administrator mode when the organisation reserves it, as every lowering
// of the protection; « Ignorer » leaves it unused until it is plugged in
// again; lent, « Ne plus utiliser ».
export function LendActions({device: d, state, busy, run}: {device: Peripheral; state: State; busy: boolean; run: Run}) {
  const [confirming, setConfirming] = useState(false);
  // « Ne plus demander »: lent without question from then on, kept by
  // osixia-atoll-agent, with the same code when it is reserved.
  const [remember, setRemember] = useState(false);
  const reserved = useReserved(state);
  const forget = d.lendRemembered && d.lendIdentity && <Button size="sm" variant="ghost" disabled={busy} onClick={() => void run(() => api().ForgetDock(d.lendIdentity!))}>Toujours demander</Button>;
  // While it prepares, only the wheel: « Toujours demander » right after
  // « Ne plus demander » read as the opposite of the choice just made.
  if (d.lend === 'preparing') return <Spinner className="text-muted-foreground"/>;
  if (d.lend === 'lent') return <>
    <Button size="sm" variant="outline" disabled={busy} onClick={() => void run(() => api().UnlendDevice(d.id))}>Ne plus utiliser</Button>
    {forget}
  </>;
  if (!d.lend || d.lend === 'refused') return null;
  const lend = () => void run(() => api().LendDevice(d.id, remember));
  const field = `remember-${d.id}`;
  return <>
    {confirming ? <div className="grid w-full gap-2 text-sm">
      <p>Cet ordinateur gérera lui-même cette station d’accueil, avec moins de protection : ce qu’elle envoie passera par lui.</p>
      <div className="flex items-center gap-2">
        <Checkbox id={field} checked={remember} disabled={busy} onCheckedChange={value => setRemember(value === true)}/>
        <Label htmlFor={field} className="font-normal">Ne plus demander</Label>
      </div>
      <div className="flex gap-2">
        <Button size="sm" disabled={busy} onClick={() => { setConfirming(false); reserved.guard(lend); }}>Utiliser</Button>
        <Button size="sm" variant="ghost" onClick={() => setConfirming(false)}>Annuler</Button>
      </div>
    </div> : <div className="flex flex-wrap justify-end gap-2">
      <Button size="sm" disabled={busy} aria-label={`Utiliser ${d.label}`} onClick={() => setConfirming(true)}>{d.lend === 'failed' ? 'Réessayer' : 'Utiliser'}</Button>
      {d.lend === 'waiting' && <Button size="sm" variant="ghost" disabled={busy} onClick={() => void run(() => api().UnlendDevice(d.id))}>Ignorer</Button>}
    </div>}
    {reserved.dialog}
  </>;
}

// A device to lend in a list, its actions at its side, the question below.
export function LendItem({device, state, busy, run}: {device: Peripheral; state: State; busy: boolean; run: Run}) {
  return <DeviceItem rows device={device} colors={{}}>
    <ItemActions className="flex-wrap justify-end"><LendActions device={device} state={state} busy={busy} run={run}/></ItemActions>
  </DeviceItem>;
}
