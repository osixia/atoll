import { Fragment, useEffect, useRef, useState, type ReactNode } from 'react';
import { ChevronRight, CircleCheck, CircleX, Ellipsis, EthernetPort, Globe, Lock, Plus, TriangleAlert, Shield, ShieldAlert, ShieldCheck, ShieldEllipsis, ShieldX, Stethoscope, RotateCw, Wifi, WifiHigh, WifiLow, WifiZero, type LucideIcon } from 'lucide-react';
import { active, api, enterprise, errorField, onView, requires, type EnterpriseLogin, type EnterpriseServer, type EthernetAddress, type EthernetInterface, type Network, type OrgWiFi, type OtherWiFi, type SavedNetwork, type State, type Tunnel } from '@/bridge';
import { cn } from '@/lib/utils';
import { lockedForAll, setBy } from '@/lib/organization';
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from '@/components/ui/collapsible';
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuSeparator, DropdownMenuTrigger } from '@/components/ui/dropdown-menu';
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle, DialogTrigger } from '@/components/dialog';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { PasswordInput } from '@/components/password-input';
import { CableDialog, certificateCable, certificateWiFi, WiFiDialog } from '@/components/org-networks';
import { settingRules } from '@/components/admin-rules';
import { Hint } from '@/components/hint';
import { Item, ItemActions, ItemContent, ItemDescription, ItemGroup, ItemMedia, ItemTitle } from '@/components/ui/item';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Switch } from '@/components/ui/switch';
import { ToggleGroup, ToggleGroupItem } from '@/components/ui/toggle-group';
import { Spinner } from '@/components/ui/spinner';
import { SettingsGroup, SettingsLabel, SettingsMore, SettingsRow } from '@/components/settings-group';
import { MiniSection } from '@/components/mini-view';
import { menuSurface, menuRows } from '@/lib/surface';

// Who keeps the page of a portal from opening: the policy or, before it
// opens, the space of the person still closed.
function portalSource(state: State) {
  return state.policyImposed?.portalPagesOff ? setBy(state, 'portalPages') : 'tant que votre espace n’est pas ouvert';
}

type Run = (action: () => Promise<void>) => Promise<void>;

// Parts shared by the network page and the compact network window.

export type Tone = 'muted' | 'warning' | 'alert' | undefined;

// Warning text keeps its usual colour; connection failures stay red.
export const toneText = (tone?: Tone) => cn(tone === 'alert' && 'text-destructive');

// The shield of a connection, violet, grey turned off: its drawing says how
// it goes (dots while connecting, a tick once its page answers, an
// exclamation mark when it does not, a cross on failure).
export type ShieldState = 'off' | 'waiting' | 'connecting' | 'on' | 'verified' | 'warning' | 'failed';
const shieldIcons: Record<ShieldState, LucideIcon> = {
  off: Shield, waiting: Shield, connecting: ShieldEllipsis, on: Shield, verified: ShieldCheck, warning: ShieldAlert, failed: ShieldX,
};

// Filled only when verified; its drawing is cut out of it. All other states
// stay outlined. In the colour of the other icons, grey when off, red or amber for
// a problem: the violet of what works goes on the frame of its card. tint:
// in violet, as in the bar, an indicator.
export function TunnelShield({state, tint = false, className}: {state: ShieldState; tint?: boolean; className?: string}) {
  const Icon = shieldIcons[state];
  const filled = state === 'verified';
  return <Icon aria-hidden strokeDasharray={state === 'waiting' ? '2 3' : undefined} className={cn(state === 'off' || state === 'waiting' ? 'text-muted-foreground' : tint ? 'text-primary'
      : state === 'failed' ? toneText('alert') : state === 'warning' && 'text-warning',
    filled && cn('fill-current [&>:not(:first-child)]:fill-none', tint ? '[&>:not(:first-child)]:stroke-primary-foreground' : '[&>:not(:first-child)]:stroke-background'),
    state === 'connecting' && 'animate-pulse', className)}/>;
}

// What a private network of the organisation waits for, in a sentence of
// its own.
export const waitingFor = ({name, waits}: Tunnel) => waits === 'account'
  ? `${name} attend votre compte : donnez-le dans la page Réseau.`
  : `Cet ordinateur n’est pas encore enregistré pour ${name} : la page Réseau dit comment faire.`;

export function tunnelStatus({link, probed, probe, failure, via, idle, waits}: Tunnel): {label: string; shield: ShieldState; tone?: Tone} {
  switch (link) {
    // Down until its account or its enrolment is given, whoever uses it;
    // otherwise while no running islet uses it (Vpn.idle): it comes up when
    // one starts.
    case 'off':
      if (waits) return {label: waits === 'account' ? 'En attente de votre compte' : 'En attente : cet ordinateur n’est pas encore enregistré', shield: 'waiting', tone: 'muted'};
      return idle ? {label: 'En attente : aucun îlot ne l’utilise en ce moment', shield: 'waiting', tone: 'muted'} : {label: 'Déconnecté', shield: 'off', tone: 'muted'};
    case 'connecting': return {label: 'Connexion en cours…', shield: 'connecting', tone: 'muted'};
    case 'failed': return {label: failure ? `Échec : ${failure}` : 'Échec de la connexion, réessayez plus tard', shield: 'failed', tone: 'alert'};
    case 'internal': return {label: 'Sur place, en direct', shield: 'verified'};
    case 'away': return {label: 'Disponible seulement sur place', shield: 'off', tone: 'muted'};
  }
  // The path of a private network, by its remote connection.
  const on = via ? 'À distance' : 'Connecté';
  if (!probed) return {label: on, shield: 'on'};
  if (probe === 'unreachable') return {label: `${on}, mais la page qui reconnaît ce réseau ne répond pas`, shield: 'warning', tone: 'warning'};
  return probe === 'reachable' ? {label: `${on}, vérifié`, shield: 'verified'} : {label: `${on}, vérification en cours…`, shield: 'on'};
}

// One tunnel. Without environment, it shows every environment using it, with
// a lock on those that cannot turn it off, those that turned it off muted.
// With one, it says whether that environment cannot turn it off; given its
// identifier (toggle), a switch turns it on or off there, locked when
// required.
export function TunnelItem({tunnel, busy, run, environment, toggle, badges = true, frame = true}: {
  tunnel: Tunnel; busy: boolean; run: Run; environment?: string; toggle?: string; badges?: boolean; frame?: boolean;
}) {
  const used = environment === undefined || active(tunnel, environment);
  // Turned off here, its own state does not matter.
  const status = used ? tunnelStatus(tunnel) : {label: 'Désactivée', shield: 'off' as ShieldState, tone: 'muted' as Tone};
  const required = environment !== undefined && requires(tunnel, environment);
  // A connection keeps its accent frame on warning or failure; its shield
  // and text carry the problem. The compact view supplies the islet's colour.
  const accented = frame && (status.shield === 'on' || status.shield === 'verified' || status.shield === 'warning' || status.shield === 'failed');
  return <Item variant="outline" size="sm" className={cn(accented && 'border-primary')}>
    <ItemMedia className="[&_svg]:size-4"><TunnelShield state={status.shield}/></ItemMedia>
    <ItemContent>
      <ItemTitle>{tunnel.name}{environment === undefined && badges && tunnel.uses.map(u => <Hint key={u.environment} label={u.required ? `Toujours pour ${u.environment}` : `${u.on ? 'Activée' : 'Désactivée'} dans ${u.environment}`}><Badge variant="outline" tabIndex={0} className={cn(!u.required && !u.on && 'text-muted-foreground')}>
        {u.required && <Lock/>}{u.environment}
      </Badge></Hint>)}</ItemTitle>
      <ItemDescription>
        <span>{status.label}</span>
        {required && ' · toujours'}
      </ItemDescription>
    </ItemContent>
    {toggle !== undefined && environment !== undefined && <ItemActions>
      {required
        ? <Hint label={`Toujours pour ${environment}, ne peut pas être coupé`}><span tabIndex={0}><Switch aria-label={`${tunnel.name} pour ${environment}`} checked disabled/></span></Hint>
        : <Switch aria-label={`${tunnel.name} pour ${environment}`} checked={used} disabled={busy}
          onCheckedChange={value => void run(() => api().SetTunnelEnabled(tunnel.id, toggle, value))}/>}
    </ItemActions>}
  </Item>;
}

// The private networks of one kind, remote or on site, at a glance, in one
// sentence: what goes wrong first, with what to do, rather than each
// tunnel. failed when a retry may help.
export function secureSummary(state: State): {text: string; tone?: Tone; failed: boolean} | null {
  const {tunnels} = state;
  if (!tunnels.length) return null;
  if (tunnels.some(t => t.link === 'failed')) {
    const advice = state.portal.detected ? (state.portal.refused ? `Ce réseau demande une connexion sur sa page, non autorisée ${portalSource(state)} : choisissez-en un autre si vous le pouvez.` : state.portal.unavailable ? 'Ce réseau demande une connexion que cet ordinateur ne peut pas afficher : choisissez-en un autre si vous le pouvez.' : 'Connectez-vous d’abord à la page du Wi-Fi.')
      : !online(state) ? 'Choisissez un Wi-Fi ou branchez un câble.'
      : 'Une nouvelle tentative a lieu toute seule.';
    return {text: `Elle ne fonctionne pas. ${advice}`, tone: 'alert', failed: true};
  }
  if (tunnels.some(t => t.link === 'connecting')) return {text: 'Connexion en cours…', tone: 'muted', failed: false};
  if (tunnels.some(t => t.link === 'on' && t.probe === 'unreachable')) return {text: 'Connecté, mais la page qui reconnaît le réseau ne répond pas.', tone: 'warning', failed: false};
  if (tunnels.every(t => t.link === 'off')) return {text: tunnels.some(t => t.idle) ? 'En attente : aucun îlot ne les utilise en ce moment.' : 'Désactivés.', tone: 'muted', failed: false};
  if (tunnels.every(t => t.link === 'off' || t.link === 'away')) return {text: 'Disponible seulement sur place.', tone: 'muted', failed: false};
  return {text: 'Active.', failed: false};
}

// Whether the station has a network: a Wi-Fi joined or a cable plugged in.
export const online = (state: State) => state.ethernet.some(e => e.connected) || (state.wifiRadio.enabled && state.networks.some(n => n.active));

// A step of the diagnostic: what it checks, how it went, and what to do.
// airplane: the step offers to turn the airplane mode off.
interface Step { title: string; ok: boolean; text: string; airplane?: boolean }

// The steps from the station to the organisation, the airplane mode first,
// as it cuts the Wi-Fi by a choice of the person; from what the station
// knows already, without new probes (ARCHITECTURE.md 9.5).
function diagnosticSteps(state: State): Step[] {
  const wifi = state.wifiRadio.enabled ? state.networks.find(n => n.active) : undefined;
  const cable = state.ethernet.some(e => e.connected);
  return [{
    // On, it is a problem only without cable: the cable still works.
    title: 'Mode avion', ok: !state.airplane || cable, airplane: state.airplane && !cable,
    text: !state.airplane ? 'Désactivé.' : cable ? 'Activé : le Wi-Fi est coupé, le câble réseau fonctionne.' : 'Activé : il coupe le Wi-Fi. Désactivez-le pour vous connecter.',
  }, {
    title: 'Wi-Fi ou câble', ok: cable || !!wifi,
    text: cable ? 'Câble réseau branché.' : wifi ? `Connecté au Wi-Fi « ${wifi.name} ».` : 'Aucun Wi-Fi ni câble : choisissez un Wi-Fi ou branchez un câble.',
  }, {
    title: 'Page de connexion du Wi-Fi', ok: !state.portal.detected,
    text: !state.portal.detected ? 'Aucune page à remplir.'
      : state.portal.refused ? `« ${state.portal.network} » demande de vous connecter sur sa page, non autorisée ${portalSource(state)} : choisissez un autre réseau si vous le pouvez.`
      : state.portal.unavailable ? `« ${state.portal.network} » demande de vous connecter sur sa page, que cet ordinateur ne peut pas afficher : choisissez un autre réseau si vous le pouvez.`
      : `« ${state.portal.network} » demande de vous connecter sur sa page : ouvrez-la depuis la page Réseau.`,
  }, {
    title: 'Internet', ok: !internetDown(state),
    text: internetText(state),
  }];
}

// What the test of connectivity of the network found, shown only: it decides
// nothing (ARCHITECTURE.md 9.4).
export const internetDown = (state: State) => state.internet === 'limited' || state.internet === 'none' || state.internet === 'ipv6Only';
// Joined to a network, but without Internet: what the tile of the page
// Réseau warns of, and the page explains.
export const joined = (state: State) => state.networks.some(n => n.active) || state.ethernet.some(e => e.connected);
export const joinedWithoutInternet = (state: State) => joined(state) && (state.internet === 'limited' || state.internet === 'ipv6Only');
export function internetText(state: State): string {
  switch (state.internet) {
    case 'full': return 'Accessible';
    case 'ipv6Only': return 'Atoll ne peut pas accéder à Internet sur ce réseau IPv6. Essayez un autre réseau.';
    case 'limited': return 'Inaccessible : le Wi-Fi ou le câble est connecté, mais Internet ne répond pas. Essayez un autre réseau, ou redémarrez la box.';
    case 'none': return 'Inaccessible';
    case 'portal': return 'Après la page de connexion du Wi-Fi';
    default: return 'Pas encore vérifié';
  }
}

// Whether a private network works: up and its page answering, directly on
// site, waiting on site, or waiting for an islet that uses it.
const tunnelOk = (t: Tunnel) => t.link === 'on' && t.probe !== 'unreachable' || t.link === 'internal' || t.link === 'away' || t.link === 'off' && !!t.idle;

// The diagnostic of the connection, behind its button, in a dialog over the
// page or the compact view it opens from, the same everywhere: the access
// to the network checked first, each step marked, then each private network
// once, with its shield; the first thing failing put forward with what to
// do. In a compact view, its button an icon in the header.
export function NetworkDiagnostic({state, busy, run, compact = false}: {state: State; busy: boolean; run: Run; compact?: boolean}) {
  return <Dialog>
    {compact
      ? <Hint label="Diagnostic"><DialogTrigger asChild><Button variant="ghost" size="icon-sm" aria-label="Diagnostic" disabled={busy}><Stethoscope/></Button></DialogTrigger></Hint>
      : <DialogTrigger asChild><Button size="sm" variant="ghost" disabled={busy}><Stethoscope/>Diagnostic</Button></DialogTrigger>}
    <DialogContent className="gap-3">
      <DialogHeader>
        <DialogTitle className="flex items-center gap-2"><Stethoscope className="size-5"/>Diagnostic</DialogTitle>
      </DialogHeader>
      <NetworkDiagnosticDetails state={state} busy={busy} run={run}/>
    </DialogContent>
  </Dialog>;
}

// The steps in the rows of a group, the first one failing in red with what
// to do; then each private network once, with its shield.
function NetworkDiagnosticDetails({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  const steps = diagnosticSteps(state);
  const first = steps.findIndex(step => !step.ok);
  const failing = first < 0 ? state.tunnels.find(t => !tunnelOk(t)) : undefined;
  return <>
    <p className="px-1 text-sm text-muted-foreground">{first >= 0 ? `Le problème vient de : ${steps[first].title.toLowerCase()}.`
      : failing ? `Le problème vient de ${failing.name}.${failing.link === 'failed' ? ' Réessayez ; si cela recommence, contactez votre support.' : failing.waits ? ` ${waitingFor(failing)}` : ''}`
      : 'Tout fonctionne.'}</p>
    <SettingsGroup>
      {steps.map((step, i) => <Item key={step.title} variant="outline" size="sm">
        <ItemMedia className={cn('[&_svg]:size-4', step.ok ? 'text-primary' : 'text-destructive')}>{step.ok ? <CircleCheck/> : <CircleX/>}</ItemMedia>
        <ItemContent>
          <ItemTitle>{step.title}</ItemTitle>
          <ItemDescription className={cn(i === first && 'text-destructive')}>{step.text}</ItemDescription>
        </ItemContent>
        {step.airplane && !state.policyImposed?.airplane && <ItemActions><Button size="sm" disabled={busy} onClick={() => void run(() => api().SetAirplaneMode(false))}>Désactiver</Button></ItemActions>}
      </Item>)}
    </SettingsGroup>
    {state.tunnels.length > 0 && <MiniSection title="Réseaux privés" action={state.tunnels.some(t => t.link === 'failed') && <Button size="sm" disabled={busy || state.vpn?.canConnect === false} onClick={() => void run(() => api().RetryTunnels())}><RotateCw/>Réessayer</Button>}>
      <SettingsGroup>{state.tunnels.map(t => <TunnelItem key={t.id} tunnel={t} busy={busy} run={run} badges={false} frame={false}/>)}</SettingsGroup>
    </MiniSection>}
  </>;
}

// Opens the page of the captive portal, which shows in its window as soon as
// the host answers: the button says it opens meanwhile.
function OpenPortalButton({busy, run, children}: {busy: boolean; run: Run; children: ReactNode}) {
  const [opening, setOpening] = useState(false);
  return <Button size="sm" disabled={busy || opening}
    onClick={() => { setOpening(true); void run(() => api().SetPortalOpen(true)).finally(() => setOpening(false)); }}>
    {opening ? <><Spinner/>Ouverture…</> : children}
  </Button>;
}

// Captive portal (ARCHITECTURE.md 9.4): the page opens only on user request,
// in a disposable system VM whose window carries a host-drawn warning. On the
// host, NetworkManager detects the portal and the page closes once it lets
// the station through.
// Beside the Wi-Fi list (listed), only for a portal the list does not show,
// on the cable: a Wi-Fi network carries its own (PortalActions).
export function PortalNotice({state, busy, run, compact = false, listed = false}: {state: State; busy: boolean; run: Run; compact?: boolean; listed?: boolean}) {
  const {portal} = state;
  if (!portal.detected || listed && state.wifiRadio.enabled && state.networks.some(n => n.active)) return null;
  return <Alert>
    <Globe/>
    <AlertTitle>Ce réseau demande de vous connecter</AlertTitle>
    <AlertDescription>
      {portal.open
        ? <p>La page de connexion est ouverte. Elle se fermera toute seule une fois connecté.</p>
        : portal.refused
          ? <p>« {portal.network} » demande de vous connecter sur sa page, non autorisée {portalSource(state)}. Choisissez un autre réseau si vous le pouvez.</p>
        : portal.unavailable
          ? <p>« {portal.network} » demande de vous connecter sur sa page, que cet ordinateur ne peut pas afficher. Choisissez un autre réseau si vous le pouvez.</p>
        : compact
          ? <p>« {portal.network} » demande de vous connecter sur sa page.</p>
          : <p>« {portal.network} » demande de vous connecter sur sa page. Elle vient de ce lieu : n’y saisissez que ce qu’il vous a donné, jamais le mot de passe de vos comptes.</p>}
      {!portal.unavailable && <div className="mt-1 flex flex-wrap gap-2">
        <PortalActions state={state} busy={busy} run={run}>Ouvrir la page de connexion</PortalActions>
      </div>}
    </AlertDescription>
  </Alert>;
}

// Ethernet interfaces of the host, the connected ones framed in violet as the
// Wi-Fi network joined; switches only where wired settings may be changed
// (the full page). rows lays them out as the rows of a settings group, a
// connected port with its icon in violet.
export function EthernetDevices({state, busy, run, rows = false}: {state: State; busy: boolean; run: Run; rows?: boolean}) {
  const [changing, setChanging] = useState<{name: string; on: boolean; since: number} | null>(null);
  // The settings asked for a port (ARCHITECTURE.md 11.6.3): a fixed address,
  // or an account.
  const [setting, setSetting] = useState<{name: string; kind: WiredKind} | null>(null);
  // The cable of the policy being changed, in the administrator mode.
  const [cablePolicy, setCablePolicy] = useState(false);
  const cable = state.orgNetworks?.cable ?? null;
  const certified = cable?.method === 'tls';
  useEffect(() => {
    if (!changing) return;
    const device = state.ethernet.find(d => d.name === changing.name);
    if (!device || (changing.on ? device.connected || device.noAddress : !device.enabled && !device.connected)) { setChanging(null); return; }
    const timer = setTimeout(() => setChanging(null), Math.max(0, 30000 - (Date.now() - changing.since)));
    return () => clearTimeout(timer);
  }, [state.ethernet, changing]);
  const change = (name: string, on: boolean) => {
    setChanging({name, on, since: Date.now()});
    void run(async () => { try { await api().SetEthernetEnabled(name, on); } catch (error) { setChanging(null); throw error; } });
  };
  const automatic = (name: string) => void run(() => api().SetEthernetAddress(name, null));
  if (!state.ethernet.length) return rows ? <SettingsGroup><SettingsRow description="Aucune prise réseau sur cet ordinateur."/></SettingsGroup>
    : <p className="text-sm text-muted-foreground">Aucune prise réseau sur cet ordinateur.</p>;
  const Group = rows ? SettingsGroup : ItemGroup;
  const editing = setting && state.ethernet.find(d => d.name === setting.name);
  return <>
    {state.ethernetError && <Alert variant="destructive"><AlertDescription>{state.ethernetError}</AlertDescription></Alert>}
    <Group className={cn(!rows && 'gap-2')}>
      {state.ethernet.map((device, i) => {
        // What the port asks first: an account the network refused, a
        // fixed address that does not let out, or no address at all. Nothing
        // for the certificate of the computer: neither would help.
        const lacking = !device.connected && !!device.noAddress;
        const ask: WiredKind | null = !device.canConfigure || !device.enabled || !device.carrier || device.certificate ? null
          : device.refused ? 'login' : lacking ? (device.asksLogin ? 'login' : device.addressClosed ? null : 'address') : null;
        return <Item key={device.name} variant="outline" size="sm" className={cn('group/network flex-wrap', !rows && device.connected && !device.unreachable && 'border-primary')}>
          <ItemMedia className={cn('[&_svg]:size-4', !device.connected && 'text-muted-foreground', rows && device.connected && !device.unreachable && 'text-primary')}><EthernetPort/></ItemMedia>
          <ItemContent>
            <ItemTitle>{portName(state.ethernet, i)}</ItemTitle>
            <ItemDescription className={toneText(device.refused ? 'alert' : device.connected && device.unreachable ? 'warning' : undefined)}>{device.forbidden ? `Non autorisée ${setBy(state, 'networkKinds')}` : device.status}{lacking && !device.certificate && noAddressEntry(state, device)}{cable?.imposed && device.canConfigure && !device.forbidden && ` · Connexion ${certified ? 'de l’ordinateur' : 'avec identifiant'} réglée ${setBy(state, 'cableAccount')}`}{device.relayed && !device.forbidden && <> · <Hint label="Cette prise utilise directement cet ordinateur pour accéder au réseau. Une défaillance de la prise peut donc l’affecter.">
              <span tabIndex={0} className="underline decoration-dotted underline-offset-2">moins protégée</span>
            </Hint></>}</ItemDescription>
          </ItemContent>
          {!device.forbidden && <ItemActions>
            {changing?.name === device.name
              ? <Button size="sm" variant={changing.on ? 'default' : 'outline'} disabled><Spinner/>{changing.on ? 'Connexion…' : 'Déconnexion…'}</Button>
              : ask ? <Button size="sm" disabled={busy} onClick={() => setSetting({name: device.name, kind: ask})}>{ask === 'login' ? (device.refused ? 'Saisir l’identifiant' : 'Se connecter avec un identifiant') : 'Saisir une adresse fixe'}</Button>
              : device.connected && device.unreachable && !device.addressClosed ? <Button size="sm" variant="outline" disabled={busy} onClick={() => automatic(device.name)}>Revenir à l’automatique</Button>
              // Without a cable, « Débranché » says it all: no button.
              : (device.connected || device.carrier) && <Button size="sm" variant={device.connected ? 'outline' : 'default'} disabled={busy || !!changing || !device.canToggle}
                className={cn(!device.connected && revealedDisabled)} onClick={() => change(device.name, !device.connected)}>{device.connected ? 'Se déconnecter' : 'Se connecter'}</Button>}
            {device.canConfigure && (device.carrier || device.address || device.identity || settingRules(state)) && (!device.addressClosed || !(certified && cable?.imposed) || device.identity || settingRules(state) && !!cable) && <WiredMenu device={device} name={portName(state.ethernet, i)} busy={busy}
              policy={settingRules(state) && (device.identity || cable) ? {locked: lockedForAll(state, 'cableAccount'), in: !!cable, include: () => void run(() => api().AdoptCable(device.name)), release: () => void run(() => api().ReleaseCable(device.name)), modify: () => setCablePolicy(true)} : undefined}
              certified={certified && cable?.imposed} certify={settingRules(state) && !cable && !lockedForAll(state, 'cableAccount') ? () => setCablePolicy(true) : undefined}
              edit={kind => setSetting({name: device.name, kind})} automatic={() => automatic(device.name)} forget={() => void run(() => api().SetEthernetLogin(device.name, null))}/>}
          </ItemActions>}
        </Item>;
      })}
    </Group>
    {editing && setting && <WiredDialog device={editing} name={portName(state.ethernet, state.ethernet.indexOf(editing))} kind={setting.kind} busy={busy} provided={certified ? undefined : cable ?? undefined} fixed={!certified && !!cable?.imposed}
      onKind={kind => setSetting({name: editing.name, kind})} onClose={() => setSetting(null)}/>}
    {cablePolicy && settingRules(state) && !lockedForAll(state, 'cableAccount') && <CableDialog key={JSON.stringify(cable)} cable={cable ?? certificateCable} state={state} busy={busy} run={run} onClose={() => setCablePolicy(false)}/>}
  </>;
}

type WiredKind = 'address' | 'login';

// The other settings of a port, out of the way: its fixed address, its
// account, and going back to the automatic.
// The administrator can adopt the login settings of a signed-in port.
type NetworkPolicy = {locked: boolean; in: boolean; include(): void; release(): void; modify(): void};

// certified: the certificate of this computer is imposed, no account may be
// given; certify asks the administrator for its server.
function WiredMenu({device, name, busy, edit, automatic, forget, policy, certified, certify}: {certified?: boolean; certify?(): void; device: EthernetInterface; name: string; busy: boolean; edit(kind: WiredKind): void; automatic(): void; forget(): void; policy?: NetworkPolicy}) {
  return <DropdownMenu modal={false}>
    <DropdownMenuTrigger asChild>
      <Button variant="ghost" size="icon-sm" aria-label={`Réglages de ${name}`} disabled={busy}><Ellipsis/></Button>
    </DropdownMenuTrigger>
    <DropdownMenuContent align="end" className={cn(menuSurface, menuRows)}>
      {!device.addressClosed && <>
        <DropdownMenuItem onSelect={() => edit('address')}>{device.address ? 'Modifier l’adresse fixe' : 'Saisir une adresse fixe'}</DropdownMenuItem>
        {device.address && <DropdownMenuItem onSelect={automatic}>Revenir à l’automatique</DropdownMenuItem>}
        {(!certified || device.identity) && <DropdownMenuSeparator/>}
      </>}
      {!certified && <DropdownMenuItem onSelect={() => edit('login')}>{device.identity ? 'Modifier l’identifiant' : 'Se connecter avec un identifiant'}</DropdownMenuItem>}
      {device.identity && <DropdownMenuItem onSelect={forget}>Oublier l’identifiant</DropdownMenuItem>}
      {certify && <DropdownMenuItem onSelect={certify}>Utiliser le certificat de cet ordinateur…</DropdownMenuItem>}
      {policy && <><DropdownMenuSeparator/><PolicyItems policy={policy}/></>}
    </DropdownMenuContent>
  </DropdownMenu>;
}

// A network and the policy, in the administrator mode: put in, as this
// computer has it; once in, changed there or taken out, this computer
// keeping it as its own.
function PolicyItems({policy}: {policy: NetworkPolicy}) {
  if (policy.locked) return <DropdownMenuItem disabled>Réglé par votre organisation</DropdownMenuItem>;
  return policy.in ? <>
    <DropdownMenuItem onSelect={policy.modify}>Modifier pour l’organisation…</DropdownMenuItem>
    <DropdownMenuItem onSelect={policy.release}>Retirer des réglages de l’organisation</DropdownMenuItem>
  </> : <DropdownMenuItem onSelect={policy.include}>Inclure dans les réglages de l’organisation</DropdownMenuItem>;
}

// Why nothing is offered where the network gives no address: the person may
// not enter one. The address the organisation gives says it already.
const noAddressEntry = (state: State, on: {addressClosed?: boolean; addressGiven?: boolean}) =>
  on.addressClosed && !on.addressGiven ? ` · Adresse fixe interdite ${setBy(state, 'localAddresses')}` : null;

// The first address of the network of address, by its mask, the usual
// gateway; empty while either is incomplete.
function firstAddress(address: string, mask: string) {
  const parts = address.trim().split('.').map(Number);
  if (parts.length !== 4 || parts.some(p => !Number.isInteger(p) || p < 0 || p > 255)) return '';
  const m = mask.trim().replace(/^\//, '');
  const dotted = m.split('.').map(Number);
  const bits = /^\d{1,2}$/.test(m) ? Number(m)
    : dotted.length === 4 ? dotted.reduce((n, b) => n + (b >>> 0).toString(2).replace(/0/g, '').length, 0) : NaN;
  if (!(bits >= 8 && bits <= 30)) return '';
  const value = ((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0;
  const first = ((value & (~0 << (32 - bits))) >>> 0) + 1;
  return [24, 16, 8, 0].map(shift => (first >>> shift) & 255).join('.');
}

// The settings of a port, asked when its network gives no address: a fixed
// address, which osixia-atoll-agent checks, or the account the network asks for
// (802.1X), as on an enterprise Wi-Fi. Nothing assumes someone behind the
// network: the text says what to check otherwise.
function WiredDialog({device, name, kind, busy, fixed, provided, onKind, onClose}: {device: EthernetInterface; name: string; kind: WiredKind; busy: boolean; fixed: boolean; provided?: EnterpriseServer; onKind(kind: WiredKind): void; onClose(): void}) {
  const [pending, setPending] = useState(false);
  const [failure, setFailure] = useState('');
  const [failed, setFailed] = useState('');
  const save = async (action: () => Promise<void>) => {
    setPending(true); setFailure(''); setFailed('');
    try { await action(); onClose(); }
    catch (cause) { setFailure(cause instanceof Error ? cause.message : String(cause)); setFailed(errorField(cause)); }
    finally { setPending(false); }
  };
  return <Dialog open onOpenChange={open => { if (!open && !pending) onClose(); }}>
    <DialogContent className="max-h-[85dvh] overflow-y-auto">
      {kind === 'address'
        ? <AddressForm key="address" id={`wired-${device.name}`} name={name} current={device.address} apply={address => api().SetEthernetAddress(device.name, address)}
          busy={busy || pending} pending={pending} failure={failure} failed={failed} save={save} other={() => { setFailure(''); setFailed(''); onKind('login'); }} cancel={onClose}/>
        : <LoginForm key={JSON.stringify([device.name, provided, fixed])} provided={provided} device={device} name={name} fixed={fixed} busy={busy || pending} pending={pending} failure={failure} save={save} other={() => { setFailure(''); setFailed(''); onKind('address'); }} cancel={onClose}/>}
    </DialogContent>
  </Dialog>;
}

// The fixed address of a saved Wi-Fi network, asked when it gave none.
function WiFiAddressDialog({network, busy, onClose}: {network: Network; busy: boolean; onClose(): void}) {
  const [pending, setPending] = useState(false);
  const [failure, setFailure] = useState('');
  const [failed, setFailed] = useState('');
  const save = async (action: () => Promise<void>) => {
    setPending(true); setFailure(''); setFailed('');
    try { await action(); onClose(); }
    catch (cause) { setFailure(cause instanceof Error ? cause.message : String(cause)); setFailed(errorField(cause)); }
    finally { setPending(false); }
  };
  return <Dialog open onOpenChange={open => { if (!open && !pending) onClose(); }}>
    <DialogContent className="max-h-[85dvh] overflow-y-auto">
      <AddressForm id={`wifi-${network.id}`} name={network.name} current={network.address} apply={address => api().SetWiFiAddress(network.id, address)}
        busy={busy || pending} pending={pending} failure={failure} failed={failed} save={save} cancel={onClose}/>
    </DialogContent>
  </Dialog>;
}

type WiredForm = {device: EthernetInterface; name: string; busy: boolean; pending: boolean; failure: string; save(action: () => Promise<void>): Promise<void>; other(): void; cancel(): void};

// A fixed address, of a port or of a Wi-Fi network; other, for a port, asks
// for an account instead.
// failed is the value osixia-atoll-agent refused (errorField), its error shown under it.
function AddressForm({id, name, current, apply, busy, pending, failure, failed, save, other, cancel}: Omit<WiredForm, 'device' | 'other'> & {
  id: string; current?: EthernetAddress; failed: string; apply(address: EthernetAddress): Promise<void>; other?(): void;
}) {
  const [address, setAddress] = useState(current?.address ?? '');
  const [mask, setMask] = useState(current ? `/${current.mask}` : '/24');
  const [gateway, setGateway] = useState(current?.gateway ?? '');
  const [dns, setDNS] = useState(current?.dns?.join(', ') ?? '');
  const [advanced, setAdvanced] = useState(false);
  const field = (['address', 'mask', 'gateway', 'dns'] as const).find(f => f === failed) ?? '';
  // An error of an advanced setting shows it.
  useEffect(() => { if (field === 'gateway' || field === 'dns') setAdvanced(true); }, [field]);
  const usual = firstAddress(address, mask);
  const error = (of: keyof EthernetAddress) => field === of && <p role="alert" className="text-sm text-destructive">{failure}</p>;
  return <form className="grid gap-4" onSubmit={event => {
    event.preventDefault();
    void save(() => apply({address, mask, gateway, dns: dns.split(/[\s,;]+/).filter(Boolean)}));
  }}>
    <DialogHeader>
      <DialogTitle>Adresse fixe · {name}</DialogTitle>
      <DialogDescription>Si ce réseau a une adresse prévue pour cet ordinateur, saisissez-la. Sinon, vérifiez que sa box ou son routeur est allumé.</DialogDescription>
    </DialogHeader>
    <div className="grid gap-3">
      <div className="grid gap-1.5">
        <Label htmlFor={`${id}-address`}>Adresse</Label>
        <Input id={`${id}-address`} autoFocus inputMode="decimal" placeholder="192.168.1.20" spellCheck={false} value={address} onChange={event => setAddress(event.target.value)} aria-invalid={field === 'address' || undefined}/>
        {error('address')}
      </div>
      <div className="grid gap-1.5">
        <Label htmlFor={`${id}-mask`}>Masque</Label>
        <Input id={`${id}-mask`} placeholder="/24 ou 255.255.255.0" spellCheck={false} value={mask} onChange={event => setMask(event.target.value)} aria-invalid={field === 'mask' || undefined}/>
        {error('mask')}
      </div>
      <Collapsible open={advanced} onOpenChange={setAdvanced} className="grid gap-3">
        <CollapsibleTrigger asChild>
          <Button type="button" variant="ghost" size="sm" className="h-auto min-h-8 w-full justify-between text-left whitespace-normal text-muted-foreground">
            <span>Réglages avancés</span><ChevronRight className={cn('transition-transform', advanced && 'rotate-90')}/>
          </Button>
        </CollapsibleTrigger>
        <CollapsibleContent className="grid gap-3">
          <div className="grid gap-1.5">
            <Label htmlFor={`${id}-gateway`}>Passerelle</Label>
            <Input id={`${id}-gateway`} inputMode="decimal" placeholder={usual || '192.168.1.1'} spellCheck={false} value={gateway} onChange={event => setGateway(event.target.value)} aria-invalid={field === 'gateway' || undefined}/>
            {error('gateway')}
          </div>
          <div className="grid gap-1.5">
            <Label htmlFor={`${id}-dns`}>DNS</Label>
            <Input id={`${id}-dns`} placeholder={gateway.trim() || usual || '192.168.1.1'} spellCheck={false} value={dns} onChange={event => setDNS(event.target.value)} aria-invalid={field === 'dns' || undefined}/>
            {error('dns')}
          </div>
          <p className="text-xs text-muted-foreground">Laissés vides, la passerelle est la première adresse du réseau, et les DNS la passerelle.</p>
        </CollapsibleContent>
      </Collapsible>
      {failure && !field && <Alert variant="destructive"><AlertDescription>{failure}</AlertDescription></Alert>}
    </div>
    <DialogFooter className={cn(other && 'sm:justify-between')}>
      {other && <Button type="button" variant="link" size="sm" className="h-auto px-0 text-muted-foreground" disabled={busy} onClick={other}>Ce réseau demande un identifiant ?</Button>}
      <div className="flex gap-2">
        <Button type="button" variant="ghost" disabled={pending} onClick={cancel}>Annuler</Button>
        <Button type="submit" disabled={busy || !address.trim() || !mask.trim()}>{pending && <Spinner/>}Utiliser</Button>
      </div>
    </DialogFooter>
  </form>;
}

function LoginForm({device, name, provided, fixed, busy, pending, failure, save, other, cancel}: WiredForm & {fixed: boolean; provided?: EnterpriseServer}) {
  const {login, edit, complete} = useEnterpriseLogin(provided, fixed);
  useEffect(() => { if (device.identity) edit({identity: device.identity}); }, []);
  return <form className="grid gap-4" onSubmit={event => {
    event.preventDefault();
    void save(() => api().SetEthernetLogin(device.name, login));
  }}>
    <DialogHeader>
      <DialogTitle>Identifiant · {name}</DialogTitle>
      <DialogDescription>{device.refused ? 'Ce réseau a refusé l’identifiant enregistré. Vérifiez-le, ainsi que le mot de passe.' : 'Ce réseau demande de se connecter avec un identifiant et un mot de passe.'}</DialogDescription>
    </DialogHeader>
    <div className="grid gap-3">
      <EnterpriseFields id={`wired-${device.name}`} provided={provided} login={login} edit={edit} fixed={fixed}/>
      {failure && <Alert variant="destructive"><AlertDescription>{failure}</AlertDescription></Alert>}
    </div>
    <DialogFooter className="sm:justify-between">
      {!device.addressClosed && <Button type="button" variant="link" size="sm" className="h-auto px-0 text-muted-foreground" disabled={busy} onClick={other}>Ce réseau demande plutôt une adresse fixe ?</Button>}
      <div className="flex gap-2">
        <Button type="button" variant="ghost" disabled={pending} onClick={cancel}>Annuler</Button>
        <Button type="submit" disabled={busy || !complete}>{pending && <Spinner/>}Se connecter</Button>
      </div>
    </DialogFooter>
  </form>;
}

// Signal groups from the backend: the strength varies all the time, its group
// seldom.
const signalGroups: {icon: LucideIcon; label: string}[] = [
  {icon: WifiZero, label: 'Signal très faible'}, {icon: WifiLow, label: 'Signal faible'},
  {icon: WifiHigh, label: 'Bon signal'}, {icon: Wifi, label: 'Excellent signal'},
];
const signalGroup = (bars: number) => signalGroups[Math.min(Math.max(bars, 0), 3)];

// What joining a network asks, in words, after its signal; a password, the
// lock beside its name says it already.
const securityWords = (n: Network) => n.security === enterprise ? ' · avec identifiant' : n.security ? '' : ' · sans mot de passe';

const scanPeriod = 30_000;

// The other Wi-Fi networks shown at first in the page Réseau, the best ones.
const wifiShown = 5;

const methods: {id: EnterpriseLogin['method']; name: string}[] = [
  {id: 'peap', name: 'PEAP (MSCHAPv2)'}, {id: 'ttls', name: 'TTLS (PAP)'},
];

// Sign-in to an enterprise network: the identity and password of the person
// first. How the network checks the sign-in, the method and the domain of
// its server, whose certificate the host checks before it sends the
// password, is in the advanced settings: filled in and folded when the
// organisation gives it, open when it does not, as on the network of another
// organisation, whose people give it. The same fields for Wi-Fi and cable.
// fixed: the organisation sets the method and the server, which osixia-atoll-agent
// applies whatever is sent: neither shown nor asked.
export function useEnterpriseLogin(provided?: EnterpriseServer, fixed = false) {
  const [login, setLogin] = useState<EnterpriseLogin>({method: provided && provided.method !== 'tls' ? provided.method : 'peap', identity: '', password: '', domain: provided?.domain ?? ''});
  const edit = (change: Partial<EnterpriseLogin>) => setLogin(current => {
    const changed = (change.domain !== undefined && change.domain !== current.domain) || (change.method !== undefined && change.method !== current.method);
    return {...current, ...change, ...(changed ? {password: ''} : {})};
  });
  const complete = !!login.identity.trim() && !!login.password && (fixed || !!login.domain);
  return {login, edit, complete};
}

export function EnterpriseFields({id, provided, login, edit, fixed = false}: {id: string; provided?: EnterpriseServer; login: EnterpriseLogin; edit(change: Partial<EnterpriseLogin>): void; fixed?: boolean}) {
  const [advanced, setAdvanced] = useState(!provided?.domain);
  return <>
    <div className="grid gap-1.5">
      <Label htmlFor={`${id}-identity`}>Identifiant</Label>
      <Input id={`${id}-identity`} autoFocus autoComplete="username" value={login.identity} onChange={event => edit({identity: event.target.value})}/>
    </div>
    <div className="grid gap-1.5">
      <Label htmlFor={`${id}-password`}>Mot de passe</Label>
      <PasswordInput id={`${id}-password`} autoComplete="current-password" value={login.password} onChange={event => edit({password: event.target.value})}/>
    </div>
    {!fixed && <Collapsible open={advanced} onOpenChange={setAdvanced} className="grid gap-3">
      <CollapsibleTrigger asChild>
        <Button type="button" variant="ghost" size="sm" className="h-auto min-h-8 w-full justify-between text-left whitespace-normal text-muted-foreground">
          <span>Réglages avancés{provided?.domain && ' · déjà renseignés'}</span><ChevronRight className={cn('transition-transform', advanced && 'rotate-90')}/>
        </Button>
      </CollapsibleTrigger>
      <CollapsibleContent className="grid gap-3">
        {!provided?.domain && <p className="text-xs text-muted-foreground">Demandez ces informations à qui gère ce réseau.</p>}
        <div className="grid gap-1.5">
          <Label htmlFor={`${id}-domain`}>Domaine du serveur</Label>
          <Input id={`${id}-domain`} placeholder="radius.exemple.fr" autoCapitalize="off" spellCheck={false} value={login.domain} onChange={event => edit({domain: event.target.value.trim()})}/>
          <p className="text-xs text-muted-foreground">Votre mot de passe n’est envoyé qu’au serveur de ce domaine, pour qu’un faux réseau ne puisse pas le récupérer.</p>
        </div>
        <div className="grid gap-1.5">
          <Label htmlFor={`${id}-method`}>Méthode</Label>
          <Select value={login.method} onValueChange={method => edit({method: method as EnterpriseLogin['method']})}>
            <SelectTrigger id={`${id}-method`}><SelectValue/></SelectTrigger>
            <SelectContent>{methods.map(m => <SelectItem key={m.id} value={m.id}>{m.name}</SelectItem>)}</SelectContent>
          </Select>
        </div>
      </CollapsibleContent>
    </Collapsible>}
  </>;
}

// « Autre réseau » beside the title of the Wi-Fi: a network typed by its
// name, masked, or out of range, to be joined once there; for everyone, and
// then added to the policy from its menu like any other.
export function OtherWiFiButton({state, busy, disabled, run}: {state: State; busy: boolean; disabled: boolean; run: Run}) {
  const [open, setOpen] = useState(false);
  // Joined by the certificate of this computer: its server, in the policy.
  const [certified, setCertified] = useState<OrgWiFi | null>(null);
  const certify = settingRules(state) && !lockedForAll(state, 'wifiNetworks') ? (name: string, hidden: boolean) => { setOpen(false); setCertified(certificateWiFi('', name, hidden)); } : undefined;
  return <><Dialog open={open} onOpenChange={setOpen}>
    <Hint label="Autre réseau : masqué, ou pas à portée">
      <DialogTrigger asChild><Button variant="ghost" size="icon-sm" aria-label="Autre réseau" disabled={busy || disabled}><Plus/></Button></DialogTrigger>
    </Hint>
    {open && <OtherWiFiDialog busy={busy} run={run} certify={certify} done={() => setOpen(false)}/>}
  </Dialog>
  {certified && <WiFiDialog wifi={certified} state={state} busy={busy} run={run} onClose={() => setCertified(null)}/>}</>;
}

type OtherSecurity = 'personal' | 'enterprise' | 'open';

function OtherWiFiDialog({busy, run, certify, done}: {busy: boolean; run: Run; certify?(name: string, hidden: boolean): void; done(): void}) {
  const id = 'other-wifi';
  const [name, setName] = useState('');
  const [security, setSecurity] = useState<OtherSecurity>('personal');
  const [password, setPassword] = useState('');
  const [hidden, setHidden] = useState(false);
  const {login, edit, complete} = useEnterpriseLogin();
  const [pending, setPending] = useState(false);
  const [failure, setFailure] = useState('');
  const ready = !!name.trim() && (security === 'open' || security === 'personal' && !!password || security === 'enterprise' && complete);
  const join = async () => {
    const other: OtherWiFi = {name, hidden, password: security === 'personal' ? password : '', enterprise: security === 'enterprise' ? login : null};
    setPending(true); setFailure('');
    try { await api().JoinOtherWiFi(other); done(); void run(async () => {}); }
    catch (cause) { setFailure(cause instanceof Error ? cause.message : String(cause)); }
    finally { setPending(false); }
  };
  return <DialogContent className="max-h-[85dvh] overflow-y-auto">
    <form className="grid gap-4" onSubmit={event => { event.preventDefault(); void join(); }}>
      <DialogHeader>
        <DialogTitle>Autre réseau</DialogTitle>
        <DialogDescription>S’il n’est pas à portée, cet ordinateur s’y connectera dès qu’il le sera.</DialogDescription>
      </DialogHeader>
      <div className="grid gap-3">
        <div className="grid gap-1.5">
          <Label htmlFor={`${id}-name`}>Nom du réseau</Label>
          <Input id={`${id}-name`} autoFocus spellCheck={false} autoCapitalize="off" maxLength={32} value={name} onChange={event => setName(event.target.value)}/>
        </div>
        <div className="grid gap-1.5">
          <Label htmlFor={`${id}-security`}>Protection</Label>
          <ToggleGroup id={`${id}-security`} type="single" variant="outline" value={security} onValueChange={v => { if (v) setSecurity(v as OtherSecurity); }} className="w-full">
            <ToggleGroupItem value="personal" className="flex-1">Mot de passe</ToggleGroupItem>
            <ToggleGroupItem value="enterprise" className="flex-1">Identifiant</ToggleGroupItem>
            <ToggleGroupItem value="open" className="flex-1">Aucune</ToggleGroupItem>
          </ToggleGroup>
        </div>
        {security === 'personal' && <div className="grid gap-1.5">
          <Label htmlFor={`${id}-password`}>Mot de passe</Label>
          <PasswordInput id={`${id}-password`} autoComplete="new-password" value={password} onChange={event => setPassword(event.target.value)}/>
        </div>}
        {security === 'enterprise' && <EnterpriseFields id={`${id}-enterprise`} login={login} edit={edit}/>}
        {security === 'enterprise' && certify && <Button type="button" variant="link" size="sm" className="h-auto w-fit px-0 text-muted-foreground" disabled={pending} onClick={() => certify(name.trim(), hidden)}>Utiliser plutôt le certificat de cet ordinateur ?</Button>}
        <SettingsRow className="px-0" title="Réseau masqué" description="Il ne diffuse pas son nom." htmlFor={`${id}-hidden`} whole>
          <Switch id={`${id}-hidden`} checked={hidden} onCheckedChange={setHidden}/>
        </SettingsRow>
        {failure && <Alert variant="destructive"><AlertDescription>{failure}</AlertDescription></Alert>}
      </div>
      <DialogFooter>
        <Button type="button" variant="ghost" disabled={pending} onClick={done}>Annuler</Button>
        <Button type="submit" disabled={busy || pending || !ready}>{pending && <Spinner/>}Se connecter</Button>
      </DialogFooter>
    </form>
  </DialogContent>;
}

function EnterpriseForm({network, busy, run, done}: {network: Network; busy: boolean; run: Run; done(): void}) {
  const {login, edit, complete} = useEnterpriseLogin(network.provided, !!network.imposed);
  return <form className="grid w-full gap-3" onSubmit={event => {
    event.preventDefault();
    void run(async () => { await api().ConnectEnterpriseWiFi(network.id, login); done(); });
  }}>
    <EnterpriseFields id={`enterprise-${network.id}`} provided={network.provided} login={login} edit={edit} fixed={!!network.imposed}/>
    <div className="flex gap-2">
      <Button type="submit" size="sm" disabled={busy || !complete}>Connecter</Button>
      <Button type="button" size="sm" variant="ghost" onClick={done}>Annuler</Button>
    </div>
  </form>;
}

// Whether the top of first and the bottom of last show in what scrolls them.
function inView(first: Element, last: Element) {
  let box = first.parentElement;
  while (box && !/auto|scroll/.test(getComputedStyle(box).overflowY)) box = box.parentElement;
  const view = box ? box.getBoundingClientRect() : {top: 0, bottom: window.innerHeight};
  return first.getBoundingClientRect().top >= view.top && last.getBoundingClientRect().bottom <= view.bottom;
}

// The name of a network port: where it is, when there are several, and a
// number only among those of the same place.
function portName(ports: EthernetInterface[], i: number) {
  if (ports.length === 1) return 'Prise réseau';
  const name = (usb?: boolean) => usb ? 'Prise réseau USB' : 'Prise réseau de cet ordinateur';
  const same = ports.filter(p => !p.usb === !ports[i].usb);
  return same.length > 1 ? `${name(ports[i].usb)} ${same.indexOf(ports[i]) + 1}` : name(ports[i].usb);
}

// The title of a group of the Wi-Fi list, also above Internet and the
// private networks of the compact network view (mini-connection).
export function GroupTitle({children, className}: {children: ReactNode; className?: string}) {
  return <h4 className={cn('pt-2 text-xs font-medium text-muted-foreground', className)}>{children}</h4>;
}

// Forgetting a network always asks first, the mark being small; it tells what
// is lost: the password of a secured network, or the connection in use.
function ForgetQuestion({network, secured, active, busy, forget, cancel}: {network: string; secured: boolean; active: boolean; busy: boolean; forget(): void; cancel(): void}) {
  return <div className="grid w-full gap-2 text-sm">
    <p>Oublier « {network} » ? {forgetLosses(secured, active).join(' ')}</p>
    <div className="flex gap-2">
      <Button size="sm" variant="destructive" disabled={busy} onClick={forget}>Oublier</Button>
      <Button size="sm" variant="ghost" onClick={cancel}>Annuler</Button>
    </div>
  </div>;
}

const forgetLosses = (secured: boolean, active: boolean) => [secured && 'Il faudra saisir de nouveau son mot de passe.', active && 'Vous serez déconnecté de ce réseau.'].filter(Boolean);

// A button of a Wi-Fi row shown only under the pointer or the keyboard, its
// place kept so that the rows do not move; always on a touch screen.
const revealedNetwork = 'opacity-0 transition-opacity group-hover/network:opacity-100 group-focus-within/network:opacity-100 group-has-[[aria-expanded=true]]/network:opacity-100 focus-visible:opacity-100 [@media(hover:none)]:opacity-100';
// The same for a button that may be greyed out, a port without its cable:
// hidden too until revealed, then greyed.
const revealedDisabled = cn(revealedNetwork, 'disabled:opacity-0 group-hover/network:disabled:opacity-50 group-focus-within/network:disabled:opacity-50 [@media(hover:none)]:disabled:opacity-50');

// The network joined first, then the saved networks, then by signal, in steps
// so that the list does not move at each search, then by name.
const wifiOrder = (a: Network, b: Network) => Number(b.active) - Number(a.active) || Number(b.saved) - Number(a.saved) || b.bars - a.bars || a.name.localeCompare(b.name, 'fr');

// Whether the Wi-Fi searches the networks: the arrows of its button turn
// (RefreshButton).
export const wifiSearching = (radio: State['wifiRadio']) => radio.present && radio.enabled && radio.scanning;

// What a captive portal asks: its page to open, or, open, to close or to
// check again; nothing when this computer cannot show it.
function PortalActions({state, busy, run, children}: {state: State; busy: boolean; run: Run; children: ReactNode}) {
  if (state.portal.unavailable) return null;
  if (!state.portal.open) return <OpenPortalButton busy={busy} run={run}>{children}</OpenPortalButton>;
  return <>
    <Button size="sm" variant="outline" disabled={busy} onClick={() => void run(() => api().SetPortalOpen(false))}>Fermer la page</Button>
    <Button size="sm" variant="ghost" disabled={busy} onClick={() => void run(() => api().CheckPortal())}>Vérifier à nouveau</Button>
  </>;
}

// Wi-Fi networks with the choice of a network; a secured network asks for its
// password in place, an enterprise network for the sign-in. A search in
// progress turns the arrows beside the title (RefreshButton); the network joined is framed
// in violet, and opens the sign-in page of its captive portal. The saved
// networks out of range stay at the very bottom, the Wi-Fi off included: they
// can be forgotten at any time. rows lays them out as the rows of settings
// groups, under their small titles (the page Réseau): the network joined in
// violet, the other networks limited to the best few until the rest is
// asked for, the saved networks out of range folded; unless fold is false,
// as in the compact view, which scrolls already.
export function WiFiNetworks({state, busy, run, rows = false, fold = true}: {state: State; busy: boolean; run: Run; rows?: boolean; fold?: boolean}) {
  const [moreShown, setMoreShown] = useState(false);
  const [awayShown, setAwayShown] = useState(false);
  const [forgetting, setForgetting] = useState('');
  // The saved network whose fixed address is being set.
  const [addressing, setAddressing] = useState<Network | null>(null);
  // The Wi-Fi of the policy being changed, in the administrator mode.
  const [policyKey, setPolicyKey] = useState('');
  // One not in the policy yet, joined by the certificate of this computer.
  const [certified, setCertified] = useState<OrgWiFi | null>(null);
  const wifiPolicy = certified ?? state.orgNetworks?.wifis.find(w => w.key === policyKey);
  const closePolicy = () => { setPolicyKey(''); setCertified(null); };
  const orgWiFi = (n: Network) => n.organization ? state.orgNetworks?.wifis.find(w => w.id === n.id) : undefined;
  const wifiLocked = lockedForAll(state, 'wifiNetworks');
  const [joining, setJoining] = useState('');
  const [password, setPassword] = useState('');
  // The network asked for, until it is joined or refuses: with the one
  // whose password is typed, it stays first, so that the list does not move
  // under the person, and stays listed if a search misses it.
  const [pending, setPending] = useState('');
  const [pinned, setPinned] = useState<Network | null>(null);
  // The network last asked for, refused or failed: it stays first, its error
  // in view, until the person asks for another or it is joined.
  const [tried, setTried] = useState('');
  const radio = state.wifiRadio;
  const scanning = radio.present && radio.enabled;
  const pin = joining || pending || tried;
  const list = useRef<HTMLDivElement>(null);
  // Put first, the network is brought into view once laid out, unless it
  // already is, with the Wi-Fi title: the page scrolls to that title, its
  // section or its card, the network right under it.
  useEffect(() => {
    if (!pin) return;
    const frame = requestAnimationFrame(() => {
      const title = list.current?.closest('section, [data-slot="card"]') ?? list.current;
      const row = list.current?.firstElementChild;
      if (title && !(row && inView(title, row))) title.scrollIntoView({block: 'start', behavior: 'smooth'});
    });
    return () => cancelAnimationFrame(frame);
  }, [pin, joining]);
  // Whether the agent showed the network asked for as being joined: once it
  // no longer does, the attempt is over, joined, refused or failed.
  const began = useRef(false);
  useEffect(() => {
    const network = state.networks.find(n => n.id === pin);
    if (network) setPinned(network);
    else if (!pin) setPinned(null);
    if (!pending) { began.current = false; return; }
    if (network?.connecting) began.current = true;
    if (network?.active) { setPending(''); setTried(''); }
    else if (network?.refused || began.current && !network?.connecting) { setTried(pending); setPending(''); }
  }, [state.networks, pin, pending]);
  // The network just joined cannot be left at once: « Se déconnecter »
  // takes the place of « Se connecter », under a second click.
  const activeID = state.networks.find(n => n.active)?.id ?? '';
  const [justJoined, setJustJoined] = useState('');
  useEffect(() => {
    if (!activeID) return;
    setJustJoined(activeID);
    const timer = setTimeout(() => setJustJoined(''), 3000);
    return () => clearTimeout(timer);
  }, [activeID]);
  // A connection answers in 45 s at most: past it, the list follows again.
  useEffect(() => {
    if (!pending) return;
    const timer = setTimeout(() => setPending(''), 60_000);
    return () => clearTimeout(timer);
  }, [pending]);
  // NetworkManager forgets the networks it has not seen for a while and
  // hardly scans while connected: search while the list is shown. Closing the
  // window only hides it, so a hidden page does not search.
  useEffect(() => {
    if (!scanning) return;
    const scan = () => { if (!document.hidden) void api().RefreshWiFi().catch(() => {}); };
    scan();
    const timer = setInterval(scan, scanPeriod);
    document.addEventListener('visibilitychange', scan);
    // A window shown again is not loaded again: it searches at each opening
    // of a view with the networks.
    const offView = onView((view, panel, device) => { if (view === 'mini' ? device === 'wifi' : panel === 'network') void api().RefreshWiFi().catch(() => {}); });
    return () => { clearInterval(timer); document.removeEventListener('visibilitychange', scan); offView(); };
  }, [scanning]);
  if (!radio.present) return rows ? <SettingsGroup><SettingsRow description="Pas de Wi-Fi sur cet ordinateur."/></SettingsGroup>
    : <p className="text-sm text-muted-foreground">Pas de Wi-Fi sur cet ordinateur.</p>;
  // One sentence for why it is off, the strongest reason first, as for the
  // Bluetooth: the switch of the computer, the organisation, the airplane mode.
  const off = !radio.hardwareEnabled ? 'Le Wi-Fi est coupé par l’interrupteur de l’ordinateur.'
    : !radio.enabled ? (state.policyImposed?.wifiOff ? `Le Wi-Fi est coupé ${setBy(state, 'wifi')}.` : state.airplane ? 'Mode avion activé : le Wi-Fi est coupé.' : 'Le Wi-Fi est désactivé.') : '';
  // A search in progress turns the arrows of the button beside the title
  // (RefreshButton); an empty list says it meanwhile.
  const near = off ? [] : state.networks;
  const pinnedNetwork = pin && !off ? near.find(n => n.id === pin) ?? (pinned?.id === pin ? pinned : undefined) : undefined;
  const others = near.filter(n => n.id !== pin).sort(wifiOrder);
  const networks = pinnedNetwork ? [pinnedNetwork, ...others] : others;
  const away = off ? [] : state.savedNetworks.filter(s => !near.some(n => n.id === s.id)).sort((a, b) => a.name.localeCompare(b.name, 'fr'));
  const notice = off || (!networks.length ? (radio.scanning ? 'Recherche des réseaux…' : 'Aucun réseau détecté.') : '');
  if (!networks.length && !away.length && !(settingRules(state) && state.orgNetworks?.wifis.length)) return !notice ? null
    : rows ? <SettingsGroup><SettingsRow description={notice}/></SettingsGroup> : <p className="text-sm text-muted-foreground">{notice}</p>;
  const forget = (id: string) => { setForgetting(''); void run(() => api().ForgetWiFi(id)); };
  const connect = (id: string, secret = '') => {
    setPending(id); setTried('');
    void run(async () => {
      try { await api().ConnectWiFi(id, secret); }
      catch (error) { setTried(id); setPending(''); throw error; }
      setJoining(''); setPassword('');
    });
  };
  // Another network being joined, the one in use is being left: it is no
  // longer shown as joined, never two at once.
  const joiningAnother = (id: string) => networks.some(n => n.id !== id && !n.active && !n.refused && (!!n.connecting || pending === n.id));
  // The network joined, or asked for, comes first, with no title.
  const first = (n: Network) => n.active || n.id === pin;
  const groups = [
    {title: '', networks: networks.filter(first)},
    {title: 'Enregistrés', networks: networks.filter(n => !first(n) && n.saved)},
    {title: 'Autres réseaux', networks: networks.filter(n => !first(n) && !n.saved)},
  ];
  // « Autres réseaux » only below other networks: alone, it says nothing.
  const above = groups[0].networks.length + groups[1].networks.length > 0;
  // An enterprise network not saved yet, which the administrator may have
  // this computer join by its certificate.
  const certifiable = (n: Network) => settingRules(state) && !wifiLocked && !n.saved && !n.forbidden && n.security === enterprise && !orgWiFi(n);
  // A network around, joined, being joined or to join.
  const item = (network: Network) => {
      const org = orgWiFi(network);
      const provided = org?.domain && org.method && org.method !== 'tls' ? {domain: org.domain, method: org.method} : network.provided;
      const connecting = !network.active && !network.refused && (!!network.connecting || pending === network.id);
      const leaving = network.active && joiningAnother(network.id);
      const active = network.active && !leaving;
      // Framed in violet in a list; in the rows of a group, its icon and the
      // word « Connecté » in violet.
      // Joining asks for its password first, when it has one and none is
      // saved or the one saved was refused.
      // An imposed Wi-Fi has its password from the organisation: only an
      // enterprise one asks for the account of the person.
      // One that recognises this computer asks nothing.
      const asks = network.certificate ? false : network.imposed ? network.security === enterprise : !!network.security;
      const join = () => asks && (!network.saved || network.refused) ? (setJoining(network.id), setPassword(''), setTried(tried === network.id ? tried : '')) : connect(network.id);
      // A network simply to join: its button shows only under the pointer
      // or the keyboard, its place kept, so that the list is not a column of
      // buttons; always shown on a touch screen, without pointer to hover.
      // Only the button joins: a click elsewhere on the row, by mistake,
      // must not join an open network. What asks for something
      // (disconnect, a new password, a sign-in page) stays shown.
      const plain = !network.active && !network.refused && !network.forbidden && !network.noAddress && !connecting && joining !== network.id && forgetting !== network.id;
      return <Item key={network.id} variant="outline" size="sm"
        className={cn('group/network flex-wrap', !rows && (active || connecting) && 'border-primary')}>
      <ItemMedia className={cn('[&_svg]:size-4', rows && (active || connecting) && 'text-primary')}>{(() => { const Icon = signalGroup(network.bars).icon; return <Icon/>; })()}</ItemMedia>
      <ItemContent>
        <ItemTitle>{network.name}{network.security && <Lock className="size-3 text-muted-foreground"/>}{active && state.portal.detected && <Badge variant="outline" className="text-warning"><TriangleAlert/>Connexion requise</Badge>}{(network.refused || network.failed) && <Badge variant="destructive">Erreur</Badge>}</ItemTitle>
        <ItemDescription>
          {network.refused && network.certificate ? 'Ce réseau a refusé cet ordinateur. Prévenez l’administrateur.'
            : network.refused && network.imposed && network.security !== enterprise ? `Mot de passe refusé : il doit être mis à jour ${setBy(state, 'wifiNetworks')}`
            : network.refused ? 'Mot de passe refusé : il a peut-être changé'
            : network.noAddress && !connecting ? <>Ce réseau ne donne pas d’adresse automatiquement{noAddressEntry(state, network)}</>
            : network.failed ? 'Connexion impossible pour le moment. Réessayez dans un instant.'
            : active && state.portal.detected ? (state.portal.open ? 'Page ouverte : elle se fermera toute seule une fois connecté.' : state.portal.refused ? `Demande de vous connecter sur une page non autorisée ${portalSource(state)}` : state.portal.unavailable ? 'Demande de vous connecter sur une page que cet ordinateur ne peut pas afficher' : 'Demande de vous connecter sur sa page.')
            : leaving ? <span className="flex items-center gap-1.5"><Spinner className="size-3.5"/>Déconnexion…</span>
            : connecting ? <span className="flex items-center gap-1.5"><Spinner className="size-3.5"/>Connexion…</span>
            : network.forbidden ? <>{signalGroup(network.bars).label} · {network.security === 'WEP' ? 'trop ancien pour être protégé' : `non autorisé ${setBy(state, 'networkKinds')}`}</>
            : <>{rows && active && <span className="text-violet-400">Connecté · </span>}{signalGroup(network.bars).label}{!network.certificate && securityWords(network)}{network.weak && ' · peu protégé'}{network.address && ` · adresse fixe ${network.address.address}${network.addressGiven ? ' réglée par votre organisation' : ''}`}{network.imposed && ` · réglé ${setBy(state, 'wifiNetworks')}`}</>}
        </ItemDescription>
      </ItemContent>
      <ItemActions>
        {active && state.portal.detected && <PortalActions state={state} busy={busy} run={run}>Ouvrir la page</PortalActions>}
        {leaving ? null : network.active
          ? <Button size="sm" variant="outline" disabled={busy || justJoined === network.id} onClick={() => void run(() => api().DisconnectWiFi())}>Se déconnecter</Button>
          : network.noAddress && !network.addressClosed && !connecting ? <Button size="sm" disabled={busy} onClick={() => setAddressing(network)}>Saisir une adresse fixe</Button>
          : !network.forbidden && joining !== network.id && <Button size="sm" disabled={busy || connecting} onClick={join}
            className={cn(plain && revealedNetwork)}>
            {network.refused ? (asks ? 'Nouveau mot de passe' : 'Réessayer') : 'Se connecter'}</Button>}
        {/* Forgetting a saved network, seldom: in its menu, shown under the
            pointer as the button beside it. */}
        {/* Its fixed address; forgetting it, but an imposed Wi-Fi, whose
            enterprise account alone is the person's to forget. */}
        {(network.saved || certifiable(network)) && !leaving && forgetting !== network.id && <DropdownMenu modal={false}>
          <DropdownMenuTrigger asChild>
            <Button variant="ghost" size="icon-sm" aria-label={`Autres actions pour ${network.name}`} disabled={busy} className={cn(revealedNetwork, 'data-[state=open]:opacity-100')}><Ellipsis/></Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end" className={cn(menuSurface, menuRows)}>
            {!network.saved && <DropdownMenuItem onSelect={() => setCertified(certificateWiFi(network.id, network.name, false))}>Utiliser le certificat de cet ordinateur…</DropdownMenuItem>}
            {network.saved && <>
            {network.organization && !network.certificate && network.security && (!network.imposed || network.security === enterprise) &&
              <DropdownMenuItem onSelect={() => { setJoining(network.id); setPassword(''); }}>{network.security === enterprise ? 'Changer d’identifiant' : 'Changer le mot de passe'}</DropdownMenuItem>}
            {network.noAddress && <DropdownMenuItem onSelect={() => connect(network.id)}>Réessayer</DropdownMenuItem>}
            {!network.addressClosed && <DropdownMenuItem onSelect={() => setAddressing(network)}>{network.address ? 'Modifier l’adresse fixe' : 'Saisir une adresse fixe'}</DropdownMenuItem>}
            {network.address && !network.addressClosed && <DropdownMenuItem onSelect={() => void run(() => api().SetWiFiAddress(network.id, null))}>Revenir à l’automatique</DropdownMenuItem>}
            {settingRules(state) && <><DropdownMenuSeparator/><PolicyItems policy={{locked: wifiLocked, in: !!org, include: () => void run(() => api().AdoptWiFi(network.id)),
              release: () => void run(() => api().ReleaseWiFi(network.id)), modify: () => setPolicyKey(org?.key ?? '')}}/></>}
            {!(network.imposed && (network.certificate || network.security !== enterprise)) && <>
              <DropdownMenuSeparator/>
              <DropdownMenuItem onSelect={() => setForgetting(network.id)}>Oublier ce réseau</DropdownMenuItem>
            </>}
            </>}
          </DropdownMenuContent>
        </DropdownMenu>}
      </ItemActions>
      {forgetting === network.id && <ForgetQuestion network={network.name} secured={!!network.security && !network.certificate} active={active} busy={busy} forget={() => forget(network.id)} cancel={() => setForgetting('')}/>}
      {joining === network.id && network.security === enterprise && <EnterpriseForm key={JSON.stringify([network.id, provided, network.imposed])} network={{...network, provided}} busy={busy} run={run} done={() => setJoining('')}/>}
      {joining === network.id && !network.imposed && network.security !== enterprise && <form className="flex w-full gap-2" onSubmit={event => { event.preventDefault(); connect(network.id, password); }}>
        <PasswordInput autoFocus aria-label={`Mot de passe de ${network.name}`} placeholder={network.refused ? 'Nouveau mot de passe' : 'Mot de passe'} value={password} onChange={event => setPassword(event.target.value)}/>
        <Button type="submit" size="sm" disabled={busy || !password}>Connecter</Button>
        <Button type="button" size="sm" variant="ghost" onClick={() => setJoining('')}>Annuler</Button>
      </form>}
    </Item>;
  };
  // A saved network out of range, which can only be forgotten.
  // Its only action, forgetting it, shown under the pointer.
  const awayItem = (network: SavedNetwork) => <Item key={network.id} variant="outline" size="sm" className="group/network flex-wrap">
      <ItemMedia className="text-muted-foreground [&_svg]:size-4"><Wifi/></ItemMedia>
      <ItemContent>
        <ItemTitle>{network.name}{network.secured && <Lock className="size-3 text-muted-foreground"/>}</ItemTitle>
        <ItemDescription>Hors de portée</ItemDescription>
      </ItemContent>
      {forgetting !== network.id && !network.imposed && <ItemActions><Button size="sm" variant="ghost" className={revealedNetwork} disabled={busy} onClick={() => setForgetting(network.id)}>Oublier</Button></ItemActions>}
      {forgetting === network.id && <ForgetQuestion network={network.name} secured={network.secured} active={false} busy={busy} forget={() => forget(network.id)} cancel={() => setForgetting('')}/>}
    </Item>;
  // A forgotten or out-of-range network still belongs to the policy.
  const otherRules = settingRules(state) ? state.orgNetworks?.wifis.filter(w => !near.some(n => n.saved && n.id === w.id)) : undefined;
  const policyRows = otherRules?.length ? <SettingsGroup>{otherRules.map(w =>
    <SettingsRow key={w.key} title={w.ssid} description={wifiLocked ? 'Réglé par votre organisation' : w.imposed ? `Wi-Fi réglé ${setBy(state, 'wifiNetworks')}` : 'Wi-Fi proposé'}>
      {!wifiLocked && <DropdownMenu modal={false}>
        <DropdownMenuTrigger asChild><Button variant="ghost" size="icon-sm" disabled={busy} aria-label={`Réglages de ${w.ssid}`}><Ellipsis/></Button></DropdownMenuTrigger>
        <DropdownMenuContent align="end" className={cn(menuSurface, menuRows)}>
          <DropdownMenuItem onSelect={() => setPolicyKey(w.key)}>Modifier pour l’organisation…</DropdownMenuItem>
          <DropdownMenuItem onSelect={() => void run(() => api().ReleaseWiFi(w.id))}>Retirer des réglages de l’organisation</DropdownMenuItem>
        </DropdownMenuContent>
      </DropdownMenu>}
    </SettingsRow>)}</SettingsGroup> : null;
  if (rows) {
    // The best few of the other networks, the rest on request: a list of
    // forty would push the rest of the page away. The network asked for is
    // first, never folded.
    const others = groups[2].networks;
    const shown = moreShown || !fold ? others : others.slice(0, wifiShown);
    const hidden = fold ? others.length - wifiShown : 0;
    const titled = (title: string, children: ReactNode) => <section className="grid gap-2" aria-label={title || undefined}>{title && <SettingsLabel>{title}</SettingsLabel>}{children}</section>;
    return <div ref={list} className="grid gap-3">
      {notice && <SettingsGroup><SettingsRow description={notice}/></SettingsGroup>}
      {groups[0].networks.length > 0 && <SettingsGroup>{groups[0].networks.map(item)}</SettingsGroup>}
      {groups[1].networks.length > 0 && titled(groups[1].title, <SettingsGroup>{groups[1].networks.map(item)}</SettingsGroup>)}
      {others.length > 0 && titled(above ? groups[2].title : '', <SettingsGroup>
        {shown.map(item)}
        {hidden > 0 && <SettingsMore open={moreShown} onOpenChange={setMoreShown}>{moreShown ? 'Afficher moins' : hidden > 1 ? `Afficher les ${hidden} autres réseaux` : 'Afficher l’autre réseau'}</SettingsMore>}
      </SettingsGroup>)}
      {away.length > 0 && (fold ? <SettingsGroup>
        <SettingsMore open={awayShown} onOpenChange={setAwayShown}>{away.length > 1 ? `${away.length} réseaux enregistrés hors de portée` : '1 réseau enregistré hors de portée'}</SettingsMore>
        {awayShown && away.map(awayItem)}
      </SettingsGroup> : titled('Hors de portée', <SettingsGroup>{away.map(awayItem)}</SettingsGroup>))}
      {addressing && <WiFiAddressDialog network={addressing} busy={busy} onClose={() => setAddressing(null)}/>}
      {policyRows}
      {wifiPolicy && !wifiLocked && settingRules(state) && <WiFiDialog key={JSON.stringify(wifiPolicy)} wifi={wifiPolicy} state={state} busy={busy} run={run} onClose={closePolicy}/>}
    </div>;
  }
  return <ItemGroup ref={list} className="gap-2">
    {notice && <p className="text-sm text-muted-foreground">{notice}</p>}
    {groups.map(group => group.networks.length > 0 && <Fragment key={group.title}>
    {group.title && (group !== groups[2] || above) && <GroupTitle>{group.title}</GroupTitle>}
    {group.networks.map(item)}
    </Fragment>)}
    {away.length > 0 && <GroupTitle>Hors de portée</GroupTitle>}
    {away.map(awayItem)}
    {addressing && <WiFiAddressDialog network={addressing} busy={busy} onClose={() => setAddressing(null)}/>}
    {policyRows}
    {wifiPolicy && !wifiLocked && settingRules(state) && <WiFiDialog key={JSON.stringify(wifiPolicy)} wifi={wifiPolicy} state={state} busy={busy} run={run} onClose={closePolicy}/>}
  </ItemGroup>;
}
